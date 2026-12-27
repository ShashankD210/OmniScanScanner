#!/usr/bin/env python3
"""OmniScan - Structured CLI interface"""
import argparse
import json
import logging
import sys
from datetime import datetime, timezone

from rich.console import Console
from rich.table import Table
from rich.panel import Panel

from omni_vapt.cve import CVEDatabase
from omni_vapt.db import DBManager
from omni_vapt.exploit import ExploitMatcher, ExploitVerifier
from omni_vapt.report import ReportGenerator
from omni_vapt.core import VaptCore
from omni_vapt.scope import normalize_target, require_authorization, require_target_in_scope

console = Console()
logger = logging.getLogger(__name__)

BANNER = r"""
[bold white]  OmniScan — Multi-Platform Vulnerability Scanner[/bold white]
[bold magenta]  Network  ·  Web  ·  CVE  ·  Exploit Verification[/bold magenta]
"""


def _display_dashboard(report):
    table = Table(title="OmniScan Results", style="bold blue")
    table.add_column("Type", style="cyan")
    table.add_column("Target", style="magenta")
    table.add_column("Detail", style="green")
    table.add_column("Severity", style="red")
    for item in report.get('network', []):
        table.add_row(
            "Network",
            str(item.get('port', '')),
            item.get('service', ''),
            item.get('severity', 'medium'),
        )
    for item in report.get('web', []):
        table.add_row(
            "Web",
            item.get('url', ''),
            item.get('status', item.get('evidence', '')),
            item.get('severity', 'high'),
        )
    console.print(table)


def cmd_scan(args):
    console.print(Panel(BANNER, border_style="cyan", padding=(0, 2)))
    console.print()

    target = args.target
    if not target:
        target = input("Enter target IP, hostname, or URL: ").strip()
    if not target:
        console.print("[red]Target is required.[/red]")
        sys.exit(1)

    try:
        require_authorization(args.authorized)
        target = normalize_target(target)
        require_target_in_scope(target, args.allow_target)
    except (PermissionError, ValueError) as exc:
        console.print(f"[red]{exc}[/red]")
        sys.exit(2)

    if not 1 <= args.request_timeout <= 30:
        console.print("[red]--request-timeout must be between 1 and 30 seconds.[/red]")
        sys.exit(2)
    if not 0 <= args.request_delay <= 5:
        console.print("[red]--request-delay must be between 0 and 5 seconds.[/red]")
        sys.exit(2)
    if not 1 <= args.max_paths <= 1000:
        console.print("[red]--max-paths must be between 1 and 1000.[/red]")
        sys.exit(2)

    console.print(f"[cyan][*][/cyan] Target: [bold]{target}[/bold]")

    cve_db = CVEDatabase(args.cve_db)
    console.print(f"[cyan][*][/cyan] Using CVE database: [bold]{args.cve_db}[/bold]")

    vapt = VaptCore(target, cve_db, request_timeout=args.request_timeout, nmap_top_ports=args.nmap_top_ports, wordlist=args.wordlist, request_delay=args.request_delay, max_paths=args.max_paths, allowed_targets=args.allow_target)
    try:
        report = vapt.run_full_audit()
    except Exception:
        logger.exception("Scan failed for target %s", target)
        console.print("[red]Scan failed. Re-run with --verbose for diagnostic details.[/red]")
        sys.exit(1)

    if report.get("errors"):
        console.print(f"[yellow][!] {len(report['errors'])} scan stage(s) reported errors; use --verbose for details.[/yellow]")

    if args.verify and report.get("web"):
        console.print("[yellow][!] Running live exploit verification on target sites...[/yellow]")
        verifier = ExploitVerifier(report["web"], timeout=args.request_timeout, allowed_targets=args.allow_target)
        verifier.run_checks()

    if args.exploit_search and report.get("network"):
        matcher = ExploitMatcher()
        for item in report["network"]:
            result = matcher.search_exploits(item["service"], item["version"])
            item["exploit_search"] = result

    if args.db:
        db = DBManager(args.db_path)
        summary = f"{len(report['network'])} network findings, {len(report['web'])} web findings"
        scan_id = db.save_scan(target, summary, report)
        for item in report["network"]:
            cve_refs = json.dumps(item.get("cves", []))
            db.save_finding(scan_id, item["type"], item.get("severity", "medium"), item.get("vulns", ""), cve_refs, asset_key=target, title=f"{item.get('service', 'Service')} {item.get('version', '')}".strip(), finding_status=item.get("finding_status", "potential"), confidence=item.get("confidence", "low"), verified=item.get("verified", False))
        for item in report["web"]:
            db.save_finding(scan_id, item["type"], item.get("severity", "high"), item.get("evidence", ""), asset_key=target, title=item.get("url", item["type"]), finding_status=item.get("finding_status", "potential"), confidence=item.get("confidence", "low"), verified=item.get("verified", False))
        console.print(f"[green][+] Findings saved to database with scan_id {scan_id}[/green]")

    if args.html or args.json or args.odf:
        report_gen = ReportGenerator()
        stamp = datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')
        if args.html:
            report_gen.generate_html_report(report, cve_db, f"omni_vapt_report_{stamp}.html")
        if args.json:
            report_gen.generate_json_report(report, cve_db, f"omni_vapt_report_{stamp}.json")
        if args.odf:
            report_gen.generate_odf_report(report, cve_db, f"omni_vapt_report_{stamp}.odt")

    _display_dashboard(report)
    console.print("[green]Scan complete.[/green]")


def cmd_cve_stats(args):
    cve_db = CVEDatabase(args.cve_db)
    stats = cve_db.get_db_stats()
    console.print("\n[bold cyan]CVE Database Statistics[/bold cyan]")
    console.print(f"Total CVEs: {stats.get('total_cves', 0)}")
    console.print(f"Unique Products: {stats.get('unique_products', 0)}")
    console.print(f"CVEs from NVD: {stats.get('nvd_count', 0)}")
    console.print(f"CVEs from CIRCL: {stats.get('circl_count', 0)}")


def cmd_cve_search(args):
    cve_db = CVEDatabase(args.cve_db)
    product = args.product
    version = args.version
    console.print(f"\n[bold cyan]Searching CVEs for {product}...[/bold cyan]")
    results = cve_db.search_cves(product, version)

    if results:
        table = Table(title=f"CVE Results for {product}", style="bold blue")
        table.add_column("CVE ID", style="cyan")
        table.add_column("Severity", style="magenta")
        table.add_column("CVSS Score", style="green")
        table.add_column("Source", style="yellow")
        for cve in results[:20]:
            table.add_row(
                cve.get("cve_id", "N/A"),
                cve.get("severity", "UNKNOWN"),
                str(cve.get("cvss_score", "N/A")),
                cve.get("source", "N/A"),
            )
        console.print(table)
    else:
        console.print("[yellow]No CVEs found.[/yellow]")



def cmd_history(args):
    db = DBManager(args.db_path)
    rows = db.list_scans(limit=args.limit, target=args.target)
    table = Table(title="Scan History", style="bold blue")
    for name in ("Scan ID", "Target", "Date", "Status", "Findings", "Summary"):
        table.add_column(name)
    for row in rows:
        table.add_row(str(row["id"]), str(row["target"]), str(row["timestamp"]),
                      str(row["status"]), str(row["finding_count"]), str(row["summary"] or ""))
    console.print(table)


def cmd_assets(args):
    db = DBManager(args.db_path)
    rows = db.list_assets(limit=args.limit)
    table = Table(title="Asset Inventory", style="bold blue")
    for name in ("Asset", "First Seen", "Last Seen", "Scans"):
        table.add_column(name)
    for row in rows:
        table.add_row(row["hostname"], row["first_seen"], row["last_seen"], str(row["scan_count"]))
    console.print(table)


def cmd_show_scan(args):
    scan = DBManager(args.db_path).get_scan(args.scan_id)
    if not scan:
        console.print(f"[red]Scan {args.scan_id} was not found.[/red]")
        sys.exit(2)
    console.print(Panel(f"Target: {scan.get('target') or scan.get('hostname')}\n"
                        f"Started: {scan.get('started_at') or scan.get('timestamp')}\n"
                        f"Status: {scan.get('status') or 'legacy'}\n"
                        f"Summary: {scan.get('summary') or ''}", title=f"Scan {args.scan_id}"))
    table = Table(title="Findings")
    for name in ("ID", "Type", "Severity", "Status", "Verified", "Evidence"):
        table.add_column(name)
    for finding in scan["findings"]:
        table.add_row(str(finding["id"]), str(finding["type"]), str(finding["severity"]),
                      str(finding.get("finding_status") or "legacy"),
                      str(bool(finding.get("verified"))), str(finding["evidence"]))
    console.print(table)


def cmd_compare(args):
    try:
        result = DBManager(args.db_path).compare_scans(args.older, args.newer)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        sys.exit(2)
    console.print(Panel(f"Comparison: scan {args.older} → scan {args.newer}\n"
                        f"New: {len(result['new'])} | Resolved: {len(result['resolved'])} | "
                        f"Persistent: {len(result['persistent'])}\n"
                        f"Target changed: {'Yes' if result['target_changed'] else 'No'}"))
    for label, key in (("New findings", "new"), ("Resolved findings", "resolved")):
        table = Table(title=label)
        table.add_column("Type")
        table.add_column("Severity")
        table.add_column("Evidence")
        for finding in result[key]:
            table.add_row(str(finding["type"]), str(finding["severity"]), str(finding["evidence"]))
        console.print(table)


def build_parser():
    parser = argparse.ArgumentParser(description="OmniScan - Multi-Platform Vulnerability Scanner")
    parser.add_argument("--verbose", action="store_true", help="Enable diagnostic logging")
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    scan = subparsers.add_parser("scan", help="Run vulnerability scan on URL or IP")
    scan.add_argument("target", nargs="?", help="Target IP, hostname, or URL")
    scan.add_argument("--html", action="store_true", help="Generate HTML report")
    scan.add_argument("--json", action="store_true", help="Generate JSON report")
    scan.add_argument("--odf", action="store_true", help="Generate ODF (OpenDocument) report")
    scan.add_argument("--db", action="store_true", help="Save findings to SQLite database")
    scan.add_argument("--db-path", default="vapt_vault.db", help="SQLite path for scan history and assets")
    scan.add_argument("--verify", action="store_true", help="Run exploit verification checks")
    scan.add_argument("--exploit-search", action="store_true", help="Search exploits via searchsploit")
    scan.add_argument("--cve-db", default="cve_database.db", help="Path to CVE database")
    scan.add_argument("--authorized", action="store_true", help="Confirm you have explicit permission to actively scan this target")
    scan.add_argument("--allow-target", action="append", default=[], metavar="HOST|IP|CIDR", help="Restrict scans to exact hostnames/IPs or CIDRs (repeatable); hostname targets with private DNS answers also require matching CIDRs")
    scan.add_argument("--request-timeout", type=float, default=5, help="HTTP request timeout in seconds (1-30, default: 5)")
    scan.add_argument("--nmap-top-ports", type=int, choices=(100, 1000), default=100, help="Number of common TCP ports to scan (default: 100)")
    scan.add_argument("--wordlist", help="Optional newline-delimited web path wordlist")
    scan.add_argument("--request-delay", type=float, default=0.25, help="Delay between web discovery requests in seconds (0-5, default: 0.25)")
    scan.add_argument("--max-paths", type=int, default=100, help="Maximum web paths to request (1-1000, default: 100)")

    cve = subparsers.add_parser("cve", help="CVE database operations")
    cve_sub = cve.add_subparsers(dest="cve_command", help="CVE subcommands")

    cve_stats = cve_sub.add_parser("stats", help="Show CVE database statistics")
    cve_stats.add_argument("--cve-db", default="cve_database.db", help="Path to CVE database")

    cve_search = cve_sub.add_parser("search", help="Search CVEs by product")
    cve_search.add_argument("product", help="Product name")
    cve_search.add_argument("version", nargs="?", help="Product version (optional)")
    cve_search.add_argument("--cve-db", default="cve_database.db", help="Path to CVE database")


    history = subparsers.add_parser("history", help="List previous scans")
    history.add_argument("--db-path", default="vapt_vault.db")
    history.add_argument("--limit", type=int, default=50)
    history.add_argument("--target", help="Filter by target")
    history.set_defaults(func=cmd_history)

    assets = subparsers.add_parser("assets", help="List discovered assets")
    assets.add_argument("--db-path", default="vapt_vault.db")
    assets.add_argument("--limit", type=int, default=100)
    assets.set_defaults(func=cmd_assets)

    show_scan = subparsers.add_parser("show-scan", help="Show a stored scan and findings")
    show_scan.add_argument("scan_id", type=int)
    show_scan.add_argument("--db-path", default="vapt_vault.db")
    show_scan.set_defaults(func=cmd_show_scan)

    compare = subparsers.add_parser("compare", help="Compare two stored scans")
    compare.add_argument("older", type=int)
    compare.add_argument("newer", type=int)
    compare.add_argument("--db-path", default="vapt_vault.db")
    compare.set_defaults(func=cmd_compare)

    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    if not args.command:
        parser.print_help()
        sys.exit(1)

    if args.command == "scan":
        cmd_scan(args)
    elif hasattr(args, "func"):
        args.func(args)
    elif args.command == "cve":
        if not args.cve_command:
            parser.parse_args([args.command, "--help"])
            sys.exit(1)
        if args.cve_command == "stats":
            cmd_cve_stats(args)
        elif args.cve_command == "search":
            cmd_cve_search(args)


if __name__ == "__main__":
    main()
