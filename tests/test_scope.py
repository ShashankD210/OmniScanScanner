import unittest

from omni_vapt.scope import normalize_target, require_authorization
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

    def test_requires_authorization(self):
        with self.assertRaises(PermissionError):
            require_authorization(False)
        require_authorization(True)


if __name__ == "__main__":
    unittest.main()
