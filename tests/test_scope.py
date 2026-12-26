import unittest

from omni_vapt.scope import normalize_target, require_authorization


class TargetValidationTests(unittest.TestCase):
    def test_hostname_is_normalized(self):
        self.assertEqual(normalize_target("Example.COM"), "http://example.com/")

    def test_https_path_and_port_are_preserved(self):
        self.assertEqual(
            normalize_target("https://example.com:8443/app"),
            "https://example.com:8443/app/",
        )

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
        with self.assertRaises(ValueError):
            normalize_target("https://example.com/?token=x")

    def test_rejects_whitespace(self):
        with self.assertRaises(ValueError):
            normalize_target("example.com/path with spaces")

    def test_requires_authorization(self):
        with self.assertRaises(PermissionError):
            require_authorization(False)
        require_authorization(True)


if __name__ == "__main__":
    unittest.main()
