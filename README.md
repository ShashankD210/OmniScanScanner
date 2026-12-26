# OmniScan Scanner

All-in-one vulnerability assessment scanner with CVE lookup, reporting, and standalone Linux build.

## Project Structure

```
├── cli.py                  # Main CLI interface
├── install.sh              # Environment setup
├── omni_vapt/              # Core Python package
├── scripts/                # Build and tool installation
├── pyproject.toml          # Package config and entry points
├── requirements.txt        # Python dependencies
├── requirements-build.txt  # Build dependencies
└── README.md               # This file
```

## Installation

### Prerequisites

- OS: Debian / Ubuntu / Parrot (x86_64)
- Privileges: `sudo` access
- Disk: >= 6 GB free
- Network: outbound HTTPS (NVD/CIRCL lookups)

### Quick Setup

```bash
# Install system tools
./scripts/tools_install.sh

# Create Python environment
python3 -m venv .venv
source .venv/bin/activate

# Install dependencies and register CLI
python -m pip install -r requirements.txt
python -m pip install -e .
```

## Usage

### Vulnerability Scan

Scan a target IP, hostname, or URL:

```bash
omni-vapt scan 127.0.0.1 --authorized
omni-vapt scan 192.168.1.100 --authorized --html --db --verify
omni-vapt scan https://example.com --authorized --html --db --verify --request-delay 0.5 --max-paths 50
```

Alternative (without installing the package):

```bash
python cli.py scan 127.0.0.1 --authorized --html --db --verify
```

### CVE Database

```bash
omni-vapt cve stats
omni-vapt cve search nginx 1.18.0

# Enterprise scan history and asset inventory
omni-vapt scan https://your-authorized-target.example --authorized --db
omni-vapt history --limit 50
omni-vapt history --target example
omni-vapt assets
omni-vapt show-scan 12
omni-vapt compare 10 12
```

### Options

| Flag | Purpose |
|------|---------|
| `scan <target>` | Run vulnerability scan on URL or IP (requires `--authorized`) |
| `--authorized` | Explicitly confirm permission to actively scan the target |
| `--request-timeout SECONDS` | HTTP timeout, from 1 to 30 seconds (default: 5) |
| `--nmap-top-ports {100,1000}` | Limit network scan to the selected common TCP ports (default: 100) |
| `--wordlist PATH` | Use a custom newline-delimited web path list |
| `--request-delay SECONDS` | Delay between web discovery requests (0-5, default: 0.25) |
| `--max-paths COUNT` | Cap web discovery requests (1-1000, default: 100) |
| `--html` | Generate HTML report |
| `--json` | Generate JSON report |
| `--odf` | Generate ODF (OpenDocument) report |
| `--db` | Save findings and scan history to SQLite database |
| `--db-path PATH` | Select the scan-history database (default: `vapt_vault.db`) |
| `history` | List saved scans, optionally filtered by target |
| `assets` | List known assets and scan counts |
| `show-scan ID` | Display a stored scan and its findings |
| `compare OLD NEW` | Compare two scans and identify new, resolved, and persistent findings |
| `--verify` | Run exploit verification checks |
| `--exploit-search` | Query ExploitDB via searchsploit |
| `cve stats` | Show CVE database statistics |
| `cve search <product> [version]` | Search CVEs by product |
| `--cve-db PATH` | Custom CVE database path |

Active scans require the `--authorized` acknowledgement. Web requests do not follow redirects, HTTP timeouts are bounded, and the default Nmap profile scans the 100 most common TCP ports with a host timeout and reduced retry rate. Web content discovery uses a validated path list, defaults to a 250 ms delay, and is capped at 100 requests. Custom wordlists are newline-delimited; blank lines and comments beginning with `#` are ignored, and traversal segments (`.` and `..`), query strings, fragments, and control characters are rejected. Discovery records status and response metadata only; response bodies are not stored. HTTP 401/403 responses are reported as restricted rather than exposed. Use `--verify` only against systems you are authorized to test. Findings from product/version keyword matching are marked as potential until independently verified.

## Enterprise scan management

When `scan --db` is enabled, OmniScan records the target asset, scan timestamp, summary, report snapshot, and structured finding metadata in SQLite. Repeated scans update the same hostname-based asset inventory entry. Use `history`, `assets`, `show-scan`, and `compare` to review scan history and track changes. Existing databases are migrated additively; existing target, scan, and finding rows are retained.

Scan comparison currently matches findings using their type, title, CVE identifier, and evidence text. A changed evidence string can therefore appear as a resolved finding plus a new finding; it is not yet a canonical vulnerability lifecycle engine.

## Outputs

- `vapt_vault.db` — asset inventory, scan history, and findings
- `cve_database.db` — CVE cache
- `omni_vapt_report_YYYYMMDD_HHMMSS.html` — HTML report

## Build Standalone Linux Binary

```bash
./scripts/build_linux.sh
```

Output: `dist/linux/omni_scan`
