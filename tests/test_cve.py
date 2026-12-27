import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from omni_vapt.cve import CVEDatabase


class CVECacheTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = CVEDatabase(str(Path(self.temp.name) / "cve.sqlite"), sleep=lambda _: None)

    def tearDown(self):
        self.temp.cleanup()

    def test_fresh_cache_skips_provider_requests(self):
        expected = [{"cve_id": "CVE-2099-1234", "source": "test"}]
        self.db._cache_results("nginx", "1.2", expected)
        with patch.object(self.db, "_search_circl") as circl, patch.object(self.db, "_search_nvd") as nvd:
            self.assertEqual(self.db.search_cves("nginx", "1.2"), expected)
        circl.assert_not_called()
        nvd.assert_not_called()

    def test_stale_cache_is_used_when_both_providers_fail(self):
        expected = [{"cve_id": "CVE-2099-5678", "source": "test"}]
        self.db._cache_results("apache", None, expected)
        import sqlite3
        with sqlite3.connect(self.db.db_path) as conn:
            conn.execute("UPDATE cve_search_cache SET cached_at='2000-01-01 00:00:00'")
        with patch.object(self.db, "_search_circl", return_value=None), patch.object(self.db, "_search_nvd", return_value=None):
            self.assertEqual(self.db.search_cves("apache"), expected)

    def test_rate_limit_retries_with_http_date_retry_after(self):
        limited = MagicMock()
        limited.status_code = 503
        limited.headers = {"Retry-After": "Wed, 21 Oct 2030 07:28:00 GMT"}
        limited.json.return_value = {"ignored": True}
        success = MagicMock()
        success.status_code = 200
        success.headers = {}
        success.json.return_value = {"ok": True}
        sleeps = []
        self.db._sleep = sleeps.append
        with patch("omni_vapt.cve.requests.get", side_effect=[limited, success]):
            self.assertEqual(self.db._request_json("https://example.test/api"), {"ok": True})
        self.assertEqual(len(sleeps), 1)
        self.assertGreaterEqual(sleeps[0], 0)
        self.assertLessEqual(sleeps[0], 30)

    def test_rate_limit_retries_with_retry_after(self):
        limited = MagicMock()
        limited.status_code = 429
        limited.headers = {"Retry-After": "0"}
        success = MagicMock()
        success.status_code = 200
        success.headers = {}
        success.json.return_value = {"ok": True}
        with patch("omni_vapt.cve.requests.get", side_effect=[limited, success]) as request:
            self.assertEqual(self.db._request_json("https://example.test/api"), {"ok": True})
        self.assertEqual(request.call_count, 2)


if __name__ == "__main__":
    unittest.main()
