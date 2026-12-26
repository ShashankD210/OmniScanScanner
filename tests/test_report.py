import tempfile
import unittest
import zipfile
from pathlib import Path

from omni_vapt.report import ReportGenerator


class ReportEscapingTests(unittest.TestCase):
    def setUp(self):
        self.generator = ReportGenerator()
        self.scan_data = {
            "network": [{
                "port": 80,
                "service": "<script>alert(1)</script>",
                "severity": "high",
                "vulns": "untrusted <b>evidence</b>",
            }],
            "web": [{
                "url": "https://example.test/<script>",
                "evidence": "payload <img src=x onerror=alert(1)>",
                "severity": "medium",
                "verified": False,
                "finding_status": "potential",
            }],
        }

    def test_html_report_escapes_untrusted_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.html"
            self.generator.generate_html_report(self.scan_data, path=str(path))
            html = path.read_text(encoding="utf-8")
            self.assertIn("&lt;script&gt;", html)
            self.assertNotIn("<script>alert(1)</script>", html)
            self.assertIn("potential", html)
            self.assertIn("Verified:</strong> No", html)

    def test_odf_report_escapes_untrusted_evidence(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.odt"
            self.generator.generate_odf_report(self.scan_data, path=str(path))
            with zipfile.ZipFile(path) as archive:
                xml = archive.read("content.xml").decode("utf-8")
            self.assertIn("&lt;script&gt;", xml)
            self.assertNotIn("<script>alert(1)</script>", xml)


if __name__ == "__main__":
    unittest.main()
