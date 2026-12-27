# OmniScan Scanner

All-in-one vulnerability assessment scanner with CVE lookup, scan history, reporting, and a standalone Linux build.

## Requirements

- Python 3.11 or newer
- Nmap installed on the host for network service discovery
- Explicit authorization for every active assessment

## Quick start

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
omni-vapt --help
```

For a source checkout, `python -m pip install -r requirements.txt` installs the core runtime dependencies.

## Optional integrations

The base installation is intentionally small. Install only the integration groups you need:

| Extra | Installs |
|---|---|
| `discovery` | DNS and web discovery helpers |
| `intel` | Shodan integration |
| `advanced-network` | Additional network and SMB tooling |
| `proxy` | Proxy and websocket tooling |
| `exploit` | pwntools |
| `all` | All optional integrations |
| `dev` | pytest, pip-audit, and build tooling |

```bash
python -m pip install -e ".[discovery,intel]"
# or
python -m pip install -e ".[all]"
```

Optional third-party tools may require additional OS packages and configuration.

## Usage

```bash
omni-vapt scan 127.0.0.1 --authorized
omni-vapt scan https://example.com --authorized --html --db --verify
omni-vapt cve stats
omni-vapt cve search nginx 1.18.0
omni-vapt history --limit 50
omni-vapt assets
omni-vapt show-scan 12
omni-vapt compare 10 12
omni-vapt --verbose scan 127.0.0.1 --authorized
```

Alternative without installing the entry point: `python cli.py scan 127.0.0.1 --authorized`.

## Safety and scope controls

Active scans require the `--authorized` acknowledgement. Only HTTP and HTTPS targets are accepted; embedded URL credentials, query strings, fragments, malformed ports, and ambiguous numeric IPv4 forms are rejected. Add one or more `--allow-target` values to restrict scans to exact hostnames/IPs or CIDR networks. Hostname entries are exact matches (not wildcards). When a hostname is authorized, the scanner resolves all A/AAAA answers, rejects non-public answers unless matching CIDR entries are also supplied, and pins HTTP and Nmap connections to validated IP addresses to prevent a second DNS lookup from changing the destination. For example: `omni-vapt scan 192.0.2.10 --authorized --allow-target 192.0.2.0/24` or `omni-vapt scan https://staging.example.com --authorized --allow-target staging.example.com`. For an authorized internal hostname, specify both its exact hostname and the permitted address range, such as `--allow-target app.internal --allow-target 10.20.0.0/16`. If no allowlist is supplied, the existing explicit-authorization behavior remains. Web content discovery uses validated relative paths, does not follow redirects, defaults to a 250 ms delay, and is capped at 100 requests. Response bodies are not stored during discovery. HTTP 401/403 responses are reported as restricted. Use `--verify` only on systems you are authorized to test.

## CVE data and resilience

CVE search results are cached in SQLite for 24 hours. Transient provider failures and rate limits receive bounded retries with backoff; if providers remain unavailable, an older cached result is used when present. Set `NVD_API_KEY` in the environment to improve NVD rate-limit headroom. Never commit API keys or local database files.

## Development

```bash
python -m pip install -e ".[dev]"
python -m unittest discover -s tests -v
python -m compileall -q cli.py omni_vapt tests
pip-audit -r requirements.txt
```

CI runs on Python 3.11 and 3.12. GitHub Actions dependencies are pinned to immutable commit SHAs, workflow permissions are scoped per job, and a scheduled zizmor audit checks workflow and Dependabot configuration. Dependabot updates have a seven-day cooldown to reduce exposure to newly published compromised dependencies. The multi-stage Dockerfile builds the application wheel in a builder stage and keeps packaging/build tooling out of the final Python 3.11 runtime image. Both stages use the same digest-pinned official Python 3.11 slim image based on Debian Trixie; the runtime refreshes Debian security updates during the build. The runtime runs as an unprivileged UID (10001); Nmap uses its unprivileged TCP connect scan mode. Build and run the production runtime target:

```bash
docker build --pull --target runtime -t omniscan .
docker run --rm omniscan --help
```

The container includes Nmap and the core Python runtime dependencies only; optional integrations and development tools are not installed in the production image. An experimental `runtime-minimal` target removes documentation payloads while retaining the same Debian/Python ABI and Nmap runtime. CI verifies the non-root UID, CLI entry point, Nmap, and a smaller filesystem footprint before this target is considered for production. The default `runtime` target remains the production image until the experimental target passes CI and is deliberately adopted. Use a source installation with the relevant extras when you need those integrations.

## Releases

The package version is maintained in `pyproject.toml`. Push a tag matching that version (for example, `v1.0.0`) to build source/wheel distributions, generate a CycloneDX environment SBOM, create SHA-256 checksums, and publish a GitHub Release with generated notes. Verify downloaded artifacts against `SHA256SUMS.txt` before use.

## Outputs

- `vapt_vault.db` — asset inventory, scan history, and findings
- `cve_database.db` — CVE cache
- `omni_vapt_report_YYYYMMDD_HHMMSS.html` — HTML report

Generated databases, reports, Python caches, and build outputs are excluded from version control.

## Build standalone Linux binary

```bash
./install.sh
./scripts/build_linux.sh
```

Output: `dist/linux/omni-scan`.

## Additional security and performance checks

- CI builds and smoke-tests the production runtime container, verifies non-root operation and Nmap TCP connect scanning, generates a CycloneDX SBOM for the final image, and creates a GitHub SBOM attestation bound to the image digest. A daily SHA-pinned Trivy scan checks HIGH and CRITICAL OS and library vulnerabilities, including those without available fixes. The complete report (including unfixed findings) is retained as a 90-day workflow artifact; scheduled scans compare it with the prior successful scheduled report and publish introduced, resolved, and recurring CVEs plus severity counts. Debian package/version manifests are archived alongside the trend report so stable-security package changes can be audited over time. The image build refreshes Debian Trixie security updates before each scan; when Debian publishes a fix, the next scheduled build incorporates it and the Trivy trend identifies the resolved finding. HIGH/CRITICAL findings with available fixes fail the build, while unfixed findings remain visible without blocking releases solely because Debian has not published a fix.
- The release workflow publishes SHA-256 checksums, build-provenance attestations, and a signed SBOM attestation for the source and wheel distributions. Before publishing, it runs `gh attestation verify` against every wheel, source archive, and the SBOM; verification failures stop the release.
- Verify a downloaded release distribution with `sha256sum -c SHA256SUMS.txt`, verify its build provenance with `gh attestation verify <artifact> -R ShashankD210/OmniScanScanner`, and verify its CycloneDX SBOM attestation with `gh attestation verify <artifact> -R ShashankD210/OmniScanScanner --predicate-type https://cyclonedx.org/bom`.
- Run the repeatable SQLite workload benchmark locally with `python scripts/benchmark_db.py --scans 500`. CI runs the same performance smoke workload to catch functional and gross query regressions.
- Hostname allowlists are exact matches. The scanner resolves A/AAAA records, checks all answers against explicit CIDRs (or rejects non-public addresses without a CIDR), and pins web and Nmap connections to a validated IP. Automatic redirects and environment proxy routing are disabled for these requests.
