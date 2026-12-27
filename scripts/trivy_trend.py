#!/usr/bin/env python3
"""Compare Trivy JSON reports and emit a compact vulnerability trend summary."""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any


def load_report(path: Path | None) -> dict[str, dict[str, str]]:
    if path is None or not path.exists():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    findings: dict[str, dict[str, str]] = {}
    for result in data.get("Results") or []:
        target = str(result.get("Target") or "unknown")
        for vuln in result.get("Vulnerabilities") or []:
            cve = str(vuln.get("VulnerabilityID") or "").strip()
            if not cve:
                continue
            package = str(vuln.get("PkgName") or "unknown")
            key = f"{cve}|{package}|{target}"
            findings[key] = {
                "cve": cve,
                "package": package,
                "target": target,
                "severity": str(vuln.get("Severity") or "UNKNOWN").upper(),
                "installed_version": str(vuln.get("InstalledVersion") or ""),
                "fixed_version": str(vuln.get("FixedVersion") or ""),
                "title": str(vuln.get("Title") or ""),
            }
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--current", type=Path, required=True)
    parser.add_argument("--previous", type=Path)
    parser.add_argument("--markdown", type=Path, required=True)
    parser.add_argument("--json-output", type=Path, required=True)
    args = parser.parse_args()

    current = load_report(args.current)
    previous = load_report(args.previous)
    current_keys, previous_keys = set(current), set(previous)
    introduced = [current[k] for k in sorted(current_keys - previous_keys)]
    resolved = [previous[k] for k in sorted(previous_keys - current_keys)]
    unchanged = [current[k] for k in sorted(current_keys & previous_keys)]
    counts = Counter(item["severity"] for item in current.values())

    result: dict[str, Any] = {
        "current_total": len(current),
        "previous_total": len(previous),
        "baseline_available": bool(args.previous and args.previous.exists()),
        "introduced": introduced,
        "resolved": resolved,
        "unchanged": unchanged,
        "severity_counts": dict(sorted(counts.items())),
    }
    args.json_output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

    lines = [
        "# Trivy vulnerability trend",
        "",
        f"- Current HIGH/CRITICAL findings: **{len(current)}**",
        f"- Previous report findings: **{len(previous)}**" if result["baseline_available"] else "- Previous report: **not available (baseline scan)**",
        f"- Newly introduced: **{len(introduced)}**",
        f"- No longer present: **{len(resolved)}**",
        f"- Unchanged: **{len(unchanged)}**",
        "",
        "## Current severity counts",
        "",
    ]
    lines.extend([f"- {severity}: {count}" for severity, count in sorted(counts.items())] or ["- No findings"])
    for heading, items in (("New findings", introduced), ("Resolved findings", resolved)):
        lines.extend(["", f"## {heading}", ""])
        if not items:
            lines.append("- None")
            continue
        for item in items[:100]:
            suffix = f" (fixed in {item['fixed_version']})" if item["fixed_version"] else ""
            lines.append(f"- **{item['cve']}** ({item['severity']}) — {item['package']} {item['installed_version']}{suffix}")
        if len(items) > 100:
            lines.append(f"- … and {len(items) - 100} more; see the JSON artifact.")
    args.markdown.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
