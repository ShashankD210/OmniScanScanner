from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "trivy_trend.py"


class TrivyTrendTests(unittest.TestCase):
    def test_reports_introduced_resolved_and_unchanged_findings(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            previous = root / "previous.json"
            current = root / "current.json"
            markdown = root / "trend.md"
            output = root / "trend.json"

            previous.write_text(json.dumps({"Results": [{
                "Target": "debian",
                "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-OLD", "PkgName": "pkg-old", "Severity": "HIGH"},
                    {"VulnerabilityID": "CVE-SAME", "PkgName": "pkg-same", "Severity": "CRITICAL"},
                ],
            }]}), encoding="utf-8")
            current.write_text(json.dumps({"Results": [{
                "Target": "debian",
                "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-NEW", "PkgName": "pkg-new", "Severity": "HIGH", "FixedVersion": "2.0"},
                    {"VulnerabilityID": "CVE-SAME", "PkgName": "pkg-same", "Severity": "CRITICAL"},
                ],
            }]}), encoding="utf-8")

            subprocess.run([
                sys.executable, str(SCRIPT),
                "--current", str(current),
                "--previous", str(previous),
                "--markdown", str(markdown),
                "--json-output", str(output),
            ], check=True, capture_output=True, text=True)

            report = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(report["current_total"], 2)
            self.assertEqual(report["previous_total"], 2)
            self.assertEqual([item["cve"] for item in report["introduced"]], ["CVE-NEW"])
            self.assertEqual([item["cve"] for item in report["resolved"]], ["CVE-OLD"])
            self.assertEqual([item["cve"] for item in report["unchanged"]], ["CVE-SAME"])
            self.assertIn("New findings", markdown.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
