import ipaddress
import unittest
from unittest.mock import MagicMock, patch

from omni_vapt.core import VaptCore


class ScanRequestScopeTests(unittest.TestCase):
    def test_web_discovery_uses_pinned_transport_and_does_not_follow_redirects(self):
        response = MagicMock()
        response.status_code = 200
        response.headers = {"Content-Type": "text/plain", "Content-Length": "0"}
        context = MagicMock()
        context.__enter__.return_value = response
        with patch("omni_vapt.core.resolve_target_addresses", return_value=[ipaddress.ip_address("203.0.113.8")]), patch(
            "omni_vapt.core.load_paths", return_value=["health/check"]
        ), patch("omni_vapt.core.pinned_get", return_value=context) as request:
            scanner = VaptCore("https://example.test/a", cve_db=object(), request_delay=0)
            scanner.web_directory_fuzz()
        args, kwargs = request.call_args
        self.assertEqual(args[0], "https://example.test/a/health/check")
        self.assertIs(kwargs["timeout"], scanner.request_timeout)
        self.assertEqual(len(scanner.report["web"]), 1)
        context.__exit__.assert_called_once()

    def test_security_header_request_uses_pinned_transport(self):
        response = MagicMock()
        response.headers = {"Content-Security-Policy": "default-src 'self'"}
        context = MagicMock()
        context.__enter__.return_value = response
        with patch("omni_vapt.core.resolve_target_addresses", return_value=["203.0.113.8"]), patch(
            "omni_vapt.core.pinned_get", return_value=context
        ) as request:
            scanner = VaptCore("https://example.test", cve_db=object())
            scanner.web_security_headers()
        self.assertEqual(request.call_args.args[0], "https://example.test/")
        context.__exit__.assert_called_once()

    def test_scanner_constructor_rejects_hostname_outside_resolved_cidr(self):
        with patch("omni_vapt.core.resolve_target_addresses", return_value=[ipaddress.ip_address("192.0.2.8")]), patch("omni_vapt.scope.resolve_target_addresses", return_value=[ipaddress.ip_address("192.0.2.8")]):
            with self.assertRaises(PermissionError):
                VaptCore(
                    "https://example.test", cve_db=object(),
                    allowed_targets=["example.test", "198.51.100.0/24"],
                )


if __name__ == "__main__":
    unittest.main()
