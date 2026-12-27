import logging
import threading
import time
from urllib.parse import urlparse

from rich.console import Console

from omni_vapt.cve import CVEDatabase
from omni_vapt.scope import normalize_target, pinned_get, require_target_in_scope, resolve_target_addresses, validate_resolved_addresses
from omni_vapt.wordlist import load_paths

console = Console()
logger = logging.getLogger(__name__)


class VaptCore:
    def __init__(self, target, cve_db=None, request_timeout=5, nmap_top_ports=100, wordlist=None, request_delay=0.25, max_paths=100, allowed_targets=None):
        self.target = normalize_target(target)
        self.allowed_targets = list(allowed_targets or [])
        require_target_in_scope(self.target, self.allowed_targets)
        resolved_addresses = resolve_target_addresses(self.target)
        validate_resolved_addresses(self.target, self.allowed_targets, resolved_addresses)
        self.resolved_target_ips = [str(address) for address in resolved_addresses]
        self.request_timeout = request_timeout
        self.nmap_top_ports = nmap_top_ports
        self.wordlist = wordlist
        self.request_delay = request_delay
        self.max_paths = max_paths
        self.cve_db = cve_db or CVEDatabase()
        self.report = {"network": [], "web": [], "errors": []}

    def _get_network_target(self):
        return ",".join(self.resolved_target_ips)

    def _normalize_target_url(self):
        target = self.target.strip()
        if target.startswith(("http://", "https://")):
            return target if target.endswith('/') else target + '/'
        return f"http://{target}/"

    def _format_cve_summary(self, cves, product, version):
        if not cves:
            return f"No known CVEs for {product} {version}"
        summary_parts = [f"{cve['cve_id']} (CVSS: {cve.get('cvss_score', 'N/A')})" for cve in cves[:5]]
        return " | ".join(summary_parts)

    def network_vuln_scan(self):
        network_target = self._get_network_target()
        console.print(f"[cyan][*][/cyan] Analyzing network services for [bold]{network_target}[/bold]...")
        try:
            import nmap
            nm = nmap.PortScanner()
            nm.scan(network_target, arguments=f'-sV --top-ports {self.nmap_top_ports} --host-timeout 5m --max-retries 1 -T2')
        except Exception as exc:
            logger.exception("Nmap scan failed for %s", network_target)
            self.report["errors"].append({"stage": "network_scan", "message": type(exc).__name__})
            return
        raw_services = []
        try:
            for host in nm.all_hosts():
                for proto in nm[host].all_protocols():
                    for port in nm[host][proto].keys():
                        service = nm[host][proto][port]
                        product = service.get('product') or service.get('name')
                        version = service.get('version') or 'unknown'
                        if product:
                            raw_services.append((host, port, product, version))
        except Exception as exc:
            logger.exception("Unable to parse Nmap results for %s", network_target)
            self.report["errors"].append({"stage": "network_scan_parse", "message": type(exc).__name__})
            return

        unique_services = {}
        for host, port, product, version in raw_services:
            key = (product, version)
            if key not in unique_services:
                unique_services[key] = []
            unique_services[key].append((host, port))

        cve_cache = {}
        for (product, version), _ in unique_services.items():
            try:
                cves = self.cve_db.search_cves(product, version)
                cve_cache[(product, version)] = cves
                time.sleep(0.5)
            except Exception as exc:
                logger.warning("CVE lookup failed for %s %s: %s", product, version, type(exc).__name__)
                cve_cache[(product, version)] = []

        for (product, version), host_ports in unique_services.items():
            cves = cve_cache.get((product, version), [])
            cve_data = self._format_cve_summary(cves, product, version)
            severity = 'low'
            if cves:
                max_score = max([c.get('cvss_score', 0) for c in cves], default=0)
                if max_score >= 9:
                    severity = 'critical'
                elif max_score >= 7:
                    severity = 'high'
                elif max_score >= 4:
                    severity = 'medium'
            for host, port in host_ports:
                self.report['network'].append({
                    'host': host,
                    'port': port,
                    'service': product,
                    'version': version,
                    'vulns': cve_data,
                    'type': 'network_service',
                    'verified': False,
                    'finding_status': 'potential',
                    'confidence': 'low',
                    'severity': severity,
                    'cves': [c['cve_id'] for c in cves[:5]]
                })

    def web_directory_fuzz(self):
        console.print(f"[cyan][*][/cyan] Fuzzing web directories on [bold]{self.target}[/bold]...")
        base_url = self._normalize_target_url()
        try:
            paths = load_paths(self.wordlist, self.max_paths)
        except ValueError as exc:
            logger.warning("Invalid web wordlist: %s", exc)
            self.report["errors"].append({"stage": "web_discovery_wordlist", "message": str(exc)})
            return
        for index, path in enumerate(paths):
            if index and self.request_delay:
                time.sleep(self.request_delay)
            url = f"{base_url.rstrip('/')}/{path}"
            try:
                with pinned_get(
                    url, timeout=self.request_timeout, allowlist=self.allowed_targets,
                    headers={"User-Agent": "OmniScan/authorized-assessment"},
                ) as res:
                    status_code = res.status_code
                    content_type = res.headers.get("Content-Type", "unknown")
                    content_length = res.headers.get("Content-Length", "unknown")
                if status_code in {200, 401, 403}:
                    accessible = status_code == 200
                    self.report["web"].append({
                        "url": url,
                        "status": "ACCESSIBLE" if accessible else "RESTRICTED",
                        "http_status": status_code,
                        "type": "web_path",
                        "verified": False,
                        "finding_status": "potential" if accessible else "observed",
                        "confidence": "low" if accessible else "high",
                        "evidence": (
                            f"HTTP {status_code}; Content-Type: {content_type}; "
                            f"Content-Length: {content_length}; response body not stored"
                        ),
                        "severity": "medium" if accessible else "info",
                    })
            except Exception as exc:
                logger.warning("Web discovery request failed for %s (%s)", url, type(exc).__name__)
                self.report["errors"].append({"stage": "web_discovery", "target": url, "message": type(exc).__name__})
                continue

    def web_security_headers(self):
        console.print(f"[cyan][*][/cyan] Checking web security headers on [bold]{self.target}[/bold]...")
        url = self._normalize_target_url()
        try:
            with pinned_get(
                url, timeout=self.request_timeout, allowlist=self.allowed_targets,
                headers={"User-Agent": "OmniScan/authorized-assessment"},
            ) as response:
                headers = response.headers
            missing = [h for h in ["X-Frame-Options", "Content-Security-Policy", "Strict-Transport-Security", "X-Content-Type-Options"] if h not in headers]
            result = {
                'url': url,
                'type': 'web_headers',
                'status': 'Complete',
                'missing_headers': missing,
                'severity': 'medium' if missing else 'low',
                'evidence': f"Missing headers: {', '.join(missing)}" if missing else "All recommended headers present",
                'verified': False,
                'finding_status': 'observed',
                'confidence': 'high'
            }
            self.report['web'].append(result)
        except Exception as exc:
            logger.warning("Security-header check failed for %s (%s)", url, type(exc).__name__)
            self.report["errors"].append({"stage": "web_security_headers", "target": url, "message": type(exc).__name__})
            self.report['web'].append({
                'url': url,
                'type': 'web_headers',
                'status': 'Error',
                'evidence': str(exc),
                'severity': 'medium',
                'verified': False,
                'finding_status': 'error',
                'confidence': 'none'
            })

    def run_full_audit(self):
        t1 = threading.Thread(target=self.network_vuln_scan)
        t2 = threading.Thread(target=self.web_directory_fuzz)
        t3 = threading.Thread(target=self.web_security_headers)
        t1.start()
        t2.start()
        t3.start()
        t1.join()
        t2.join()
        t3.join()
        self.finalize_report()
        return self.report

    def finalize_report(self):
        console.print("\n[bold]--- VAPT FINAL SUMMARY ---[/bold]")
        console.print(f"Network Findings: {len(self.report['network'])}")
        console.print(f"Web Findings: {len(self.report['web'])}")
        if self.report.get("errors"):
            console.print(f"[yellow]Scan errors: {len(self.report['errors'])} (use --verbose for details)[/yellow]")
