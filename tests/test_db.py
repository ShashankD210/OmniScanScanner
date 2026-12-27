import tempfile
import unittest
from pathlib import Path

from omni_vapt.db import DBManager


class EnterpriseDatabaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = DBManager(str(Path(self.temp.name) / "enterprise.db"))

    def tearDown(self):
        self.temp.cleanup()

    def test_asset_inventory_and_scan_history(self):
        first = self.db.save_scan("https://example.test/", "1 finding", {"web": []})
        second = self.db.save_scan("https://example.test/", "0 findings", {"web": []})
        assets = self.db.list_assets()
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0]["scan_count"], 2)
        history = self.db.list_scans(target="example.test")
        self.assertEqual([row["id"] for row in history], [second, first])

    def test_finding_details_and_scan_comparison(self):
        first = self.db.save_scan("example.test", "1 finding")
        self.db.save_finding(first, "web_headers", "medium", "Missing CSP",
                             finding_status="observed", confidence="high")
        second = self.db.save_scan("example.test", "1 finding")
        self.db.save_finding(second, "web_headers", "medium", "Missing CSP",
                             finding_status="observed", confidence="high")
        self.db.save_finding(second, "web_path", "medium", "Accessible path",
                             finding_status="potential", confidence="low")
        comparison = self.db.compare_scans(first, second)
        self.assertEqual(len(comparison["new"]), 1)
        self.assertEqual(len(comparison["persistent"]), 1)
        self.assertEqual(len(comparison["resolved"]), 0)

    def test_missing_scan_returns_none(self):
        self.assertIsNone(self.db.get_scan(9999))


    def test_refuses_database_from_newer_schema_version(self):
        import sqlite3
        newer_path = Path(self.temp.name) / "newer.db"
        conn = sqlite3.connect(newer_path)
        conn.execute("PRAGMA user_version = 999")
        conn.commit()
        conn.close()
        with self.assertRaisesRegex(RuntimeError, "newer than supported"):
            DBManager(str(newer_path))
\n    def test_legacy_schema_is_migrated(self):
        import sqlite3
        legacy_path = Path(self.temp.name) / "legacy.db"
        conn = sqlite3.connect(legacy_path)
        conn.execute("CREATE TABLE targets (id INTEGER PRIMARY KEY, ip TEXT, hostname TEXT)")
        conn.execute("CREATE TABLE scans (id INTEGER PRIMARY KEY, target_id INTEGER, timestamp DATETIME DEFAULT CURRENT_TIMESTAMP, summary TEXT)")
        conn.execute("CREATE TABLE findings (id INTEGER PRIMARY KEY, scan_id INTEGER, type TEXT, severity TEXT, evidence TEXT, cve_references TEXT)")
        conn.commit()
        conn.close()
        migrated = DBManager(str(legacy_path))
        self.assertEqual(migrated.list_scans(), [])
        with migrated._connect() as migrated_conn:
            self.assertEqual(migrated_conn.execute("PRAGMA user_version").fetchone()[0], DBManager.SCHEMA_VERSION)
        DBManager(str(legacy_path))  # Migration is idempotent.
        with migrated._connect() as migrated_conn:
            self.assertEqual(migrated_conn.execute("PRAGMA user_version").fetchone()[0], DBManager.SCHEMA_VERSION)


if __name__ == "__main__":
    unittest.main()
