"""Local-only HTTP integration tests; no external network access is used."""
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from omni_vapt.core import VaptCore


class _Handler(BaseHTTPRequestHandler):
    requests_seen = []

    def do_GET(self):
        type(self).requests_seen.append(self.path)
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://example.invalid/should-not-follow")
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", "2")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *_args):
        pass


class LocalHttpIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _Handler.requests_seen = []
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def test_web_discovery_uses_only_local_server_and_does_not_follow_redirect(self):
        scanner = VaptCore(
            self.base_url,
            cve_db=object(),
            request_delay=0,
            allowed_targets=["127.0.0.1/32"],
        )
        scanner.web_directory_fuzz = scanner.web_directory_fuzz
        from unittest.mock import patch
        with patch("omni_vapt.core.load_paths", return_value=["ok", "redirect"]):
            scanner.web_directory_fuzz()

        self.assertEqual(_Handler.requests_seen[-2:], ["/ok", "/redirect"])
        self.assertEqual(len(scanner.report["web"]), 1)
        self.assertEqual(scanner.report["web"][0]["http_status"], 200)

    def test_scope_allowlist_blocks_nonmatching_target_before_requests(self):
        with self.assertRaises(PermissionError):
            VaptCore(
                "http://127.0.0.1",
                cve_db=object(),
                allowed_targets=["192.0.2.0/24"],
            )


if __name__ == "__main__":
    unittest.main()
