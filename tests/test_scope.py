import ipaddress
import unittest
from unittest.mock import patch

from omni_vapt.scope import _PinnedHTTPConnection, normalize_target, require_authorization, require_target_in_scope, validate_scope_allowlist
from omni_vapt.wordlist import validate_path


class TargetValidationTests(unittest.TestCase):
    def test_hostname_is_normalized(self):
        self.assertEqual(normalize_target("Example.COM"), "http://example.com/")

    def test_https_path_and_port_are_preserved(self):
        self.assertEqual(normalize_target("https://example.com:8443/app"), "https://example.com:8443/app/")

    def test_ipv6_is_bracketed(self):
        self.assertEqual(normalize_target("https://[2001:db8::1]"), "https://[2001:db8::1]/")

    def test_bare_ipv6_is_bracketed(self):
        self.assertEqual(normalize_target("2001:db8::1"), "http://[2001:db8::1]/")

    def test_rejects_unsupported_scheme(self):
        with self.assertRaises(ValueError):
            normalize_target("ftp://example.com")

    def test_rejects_embedded_credentials(self):
        with self.assertRaises(ValueError):
            normalize_target("https://user:pass@example.com")


    def test_rejects_single_backslash_in_authority(self):
        with self.assertRaises(ValueError):
            normalize_target(r"https://example.com\@127.0.0.1")

    def test_rejects_query_and_fragment(self):
        for target in ("https://example.com/?token=x", "https://example.com/#fragment"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                normalize_target(target)

    def test_rejects_whitespace(self):
        with self.assertRaises(ValueError):
            normalize_target("example.com/path with spaces")

    def test_rejects_invalid_ports(self):
        for target in ("https://example.com:0", "https://example.com:65536", "https://example.com:bad"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                normalize_target(target)

    def test_rejects_ambiguous_numeric_ipv4_forms(self):
        for target in ("http://127.1", "http://2130706433", "http://0177.0.0.1"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                normalize_target(target)

    def test_rejects_backslash_authority_confusion(self):
        with self.assertRaises(ValueError):
            normalize_target("https://example.com\\\\@127.0.0.1")

    def test_wordlist_rejects_scope_escape_paths(self):
        for path in ("../etc/passwd", "a/../../etc/passwd", "..\\\\windows\\\\system.ini", "a?b=1", "/"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                validate_path(path)

    def test_wordlist_accepts_bounded_relative_paths(self):
        self.assertEqual(validate_path("/admin/login/"), "admin/login")


    def test_exact_hostname_allowlist(self):
        with patch("omni_vapt.scope.resolve_target_addresses", return_value=[ipaddress.ip_address("8.8.8.8")]):
            require_target_in_scope("https://Example.COM/path", ["example.com"])
            with self.assertRaises(PermissionError):
                require_target_in_scope("https://sub.example.com", ["example.com"])

    def test_hostname_allowlist_rejects_private_dns_answer_without_cidr(self):
        with patch("omni_vapt.scope.resolve_target_addresses", return_value=[ipaddress.ip_address("10.0.0.5")]):
            with self.assertRaises(PermissionError):
                require_target_in_scope("https://example.com", ["example.com"])


    def test_hostname_allowlist_rejects_multicast_dns_answer(self):
        with patch("omni_vapt.scope.resolve_target_addresses", return_value=[ipaddress.ip_address("224.0.0.1")]):
            with self.assertRaises(PermissionError):
                require_target_in_scope("https://example.com", ["example.com"])
\n    def test_hostname_and_cidr_allowlist_checks_every_dns_answer(self):
        with patch("omni_vapt.scope.resolve_target_addresses", return_value=[ipaddress.ip_address("10.0.0.5"), ipaddress.ip_address("10.0.1.5")]):
            require_target_in_scope("https://internal.example", ["internal.example", "10.0.0.0/16"])
        with patch("omni_vapt.scope.resolve_target_addresses", return_value=[ipaddress.ip_address("10.0.0.5"), ipaddress.ip_address("192.168.1.8")]):
            with self.assertRaises(PermissionError):
                require_target_in_scope("https://internal.example", ["internal.example", "10.0.0.0/16"])

    def test_cidr_allowlist_matches_literal_ip_only(self):
        require_target_in_scope("192.0.2.12", ["192.0.2.0/24"])
        with self.assertRaises(PermissionError):
            require_target_in_scope("192.0.3.12", ["192.0.2.0/24"])
        with patch("omni_vapt.scope.resolve_target_addresses", return_value=[ipaddress.ip_address("192.0.2.25")]):
            require_target_in_scope("scanner.example.com", ["192.0.2.0/24"])
        with patch("omni_vapt.scope.resolve_target_addresses", return_value=[ipaddress.ip_address("192.0.3.25")]):
            with self.assertRaises(PermissionError):
                require_target_in_scope("scanner.example.com", ["192.0.2.0/24"])

    def test_allowlist_rejects_invalid_entries(self):
        for entry in ("", "bad host", "https://example.com"):
            with self.subTest(entry=entry), self.assertRaises(ValueError):
                validate_scope_allowlist([entry])

    def test_empty_allowlist_preserves_authorized_open_scope(self):
        require_target_in_scope("https://example.com", [])


    def test_http_transport_connects_to_pinned_ip_not_hostname_dns(self):
        with patch("omni_vapt.scope.create_connection", return_value=object()) as connect:
            connection = _PinnedHTTPConnection(
                "approved.example", port=8080, pinned_ip="203.0.113.7", timeout=3
            )
            connection._new_conn()
        self.assertEqual(connect.call_args.args[0], ("203.0.113.7", 8080))

    def test_requires_authorization(self):
        with self.assertRaises(PermissionError):
            require_authorization(False)
        require_authorization(True)


if __name__ == "__main__":
    unittest.main()
