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
| `--db` | Save findings to SQLite database |
| `--verify` | Run exploit verification checks |
| `--exploit-search` | Query ExploitDB via searchsploit |
| `cve stats` | Show CVE database statistics |
| `cve search <product> [version]` | Search CVEs by product |
| `--cve-db PATH` | Custom CVE database path |

Active scans require the `--authorized` acknowledgement. Web requests do not follow redirects, HTTP timeouts are bounded, and the default Nmap profile scans the 100 most common TCP ports with a host timeout and reduced retry rate. Web content discovery uses a validated path list, defaults to a 250 ms delay, and is capped at 100 requests. Custom wordlists are newline-delimited; blank lines and comments beginning with `#` are ignored, and traversal segments (`.` and `..`), query strings, fragments, and control characters are rejected. Discovery records status and response metadata only; response bodies are not stored. HTTP 401/403 responses are reported as restricted rather than exposed. Use `--verify` only against systems you are authorized to test. Findings from product/version keyword matching are marked as potential until independently verified.

## Outputs

- `vapt_vault.db` — scan findings
- `cve_database.db` — CVE cache
- `omni_vapt_report_YYYYMMDD_HHMMSS.html` — HTML report

## Build Standalone Linux Binary

```bash
./scripts/build_linux.sh
```

Output: `dist/linux/omni_scan`
