import unittest
from unittest.mock import MagicMock, patch

from omni_vapt.core import VaptCore


class ScanRequestScopeTests(unittest.TestCase):
    def test_web_discovery_does_not_follow_redirects_or_change_host(self):
        response = MagicMock()
        response.status_code = 200
        response.headers = {"Content-Type": "text/plain", "Content-Length": "0"}
        scanner = VaptCore("https://example.test/a", cve_db=object(), request_delay=0)
        with patch("omni_vapt.core.load_paths", return_value=["health/check"]), patch(
            "requests.get", return_value=response
        ) as request:
            scanner.web_directory_fuzz()
        args, kwargs = request.call_args
        self.assertEqual(args[0], "https://example.test/a/health/check")
        self.assertIs(kwargs["allow_redirects"], False)
        self.assertEqual(len(scanner.report["web"]), 1)
        response.close.assert_called_once()

    def test_security_header_request_does_not_follow_redirects(self):
        response = MagicMock()
        response.headers = {"Content-Security-Policy": "default-src 'self'"}
        scanner = VaptCore("https://example.test", cve_db=object())
        with patch("requests.get", return_value=response) as request:
            scanner.web_security_headers()
        self.assertIs(request.call_args.kwargs["allow_redirects"], False)
        response.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
