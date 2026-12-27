"""SQLite-backed asset inventory, scan history, and finding storage."""
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from urllib.parse import urlsplit


class DBManager:
    SCHEMA_VERSION = 1

    def __init__(self, path="vapt_vault.db"):
        self.path = path
        self.init_db()

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    @staticmethod
    def _asset_parts(target):
        parsed = urlsplit(target if "://" in target else f"//{target}")
        hostname = parsed.hostname or target
        return hostname, hostname.lower()

    def init_db(self):
        with self._connect() as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS targets (
                id INTEGER PRIMARY KEY, ip TEXT, hostname TEXT)""")
            conn.execute("""CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY, target_id INTEGER,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP, summary TEXT)""")
            conn.execute("""CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY, scan_id INTEGER,
                type TEXT, severity TEXT, evidence TEXT, cve_references TEXT)""")
            conn.execute("""CREATE TABLE IF NOT EXISTS assets (
                id INTEGER PRIMARY KEY, asset_key TEXT NOT NULL UNIQUE,
                hostname TEXT NOT NULL, first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL, scan_count INTEGER NOT NULL DEFAULT 0)""")
            conn.execute("""CREATE TABLE IF NOT EXISTS scan_metadata (
                scan_id INTEGER PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
                target TEXT NOT NULL, started_at TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'completed',
                report_json TEXT NOT NULL DEFAULT '{}')""")
            conn.execute("""CREATE TABLE IF NOT EXISTS finding_details (
                finding_id INTEGER PRIMARY KEY REFERENCES findings(id) ON DELETE CASCADE,
                asset_key TEXT, title TEXT, finding_status TEXT,
                confidence TEXT, verified INTEGER NOT NULL DEFAULT 0,
                cve_id TEXT, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL)""")
            self._ensure_column(conn, "findings", "cve_references", "TEXT")
            self._ensure_column(conn, "scans", "summary", "TEXT")
            current_version = conn.execute("PRAGMA user_version").fetchone()[0]
            if current_version > self.SCHEMA_VERSION:
                raise RuntimeError(
                    f"Database schema version {current_version} is newer than supported "
                    f"version {self.SCHEMA_VERSION}."
                )
            conn.execute(f"PRAGMA user_version = {self.SCHEMA_VERSION}")

    @staticmethod
    def _ensure_column(conn, table, column, definition):
        columns = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
        if column not in columns:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    def save_scan(self, target, summary, report=None, status="completed"):
        now = datetime.now(timezone.utc).isoformat()
        hostname, asset_key = self._asset_parts(target)
        report = report or {}
        with self._connect() as conn:
            asset = conn.execute("SELECT id, first_seen, scan_count FROM assets WHERE asset_key=?", (asset_key,)).fetchone()
            if asset:
                conn.execute("UPDATE assets SET last_seen=?, scan_count=scan_count+1 WHERE id=?", (now, asset["id"]))
                target_id = conn.execute("SELECT id FROM targets WHERE hostname=? ORDER BY id LIMIT 1", (hostname,)).fetchone()
                if target_id:
                    target_id = target_id["id"]
                else:
                    cur = conn.execute("INSERT INTO targets(ip, hostname) VALUES (?, ?)", (hostname, hostname))
                    target_id = cur.lastrowid
            else:
                cur = conn.execute("INSERT INTO assets(asset_key, hostname, first_seen, last_seen, scan_count) VALUES (?, ?, ?, ?, 1)", (asset_key, hostname, now, now))
                cur = conn.execute("INSERT INTO targets(ip, hostname) VALUES (?, ?)", (hostname, hostname))
                target_id = cur.lastrowid
            cur = conn.execute("INSERT INTO scans(target_id, summary) VALUES (?, ?)", (target_id, summary))
            scan_id = cur.lastrowid
            conn.execute(
                "INSERT INTO scan_metadata(scan_id, target, started_at, status, report_json) VALUES (?, ?, ?, ?, ?)",
                (scan_id, target, now, status, json.dumps(report, sort_keys=True, default=str)),
            )
        return scan_id

    def save_finding(self, scan_id, v_type, severity, evidence, cve_refs=None,
                     asset_key=None, title=None, finding_status="potential",
                     confidence="low", verified=False, cve_id=None):
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as conn:
            cur = conn.execute(
                """INSERT INTO findings(scan_id, type, severity, evidence, cve_references)
                   VALUES (?, ?, ?, ?, ?)""",
                (scan_id, v_type, severity, evidence, cve_refs or ""),
            )
            finding_id = cur.lastrowid
            conn.execute(
                """INSERT INTO finding_details
                   (finding_id, asset_key, title, finding_status, confidence,
                    verified, cve_id, first_seen, last_seen)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (finding_id, asset_key, title or v_type, finding_status,
                 confidence, int(bool(verified)), cve_id, now, now),
            )
        return finding_id

    def list_scans(self, limit=50, target=None):
        limit = max(1, min(int(limit), 500))
        query = """SELECT s.id, s.timestamp, s.summary,
                          COALESCE(m.target, t.hostname, t.ip, 'unknown') AS target,
                          COALESCE(m.status, 'legacy') AS status,
                          (SELECT COUNT(*) FROM findings f WHERE f.scan_id=s.id) AS finding_count
                   FROM scans s LEFT JOIN targets t ON t.id=s.target_id
                   LEFT JOIN scan_metadata m ON m.scan_id=s.id"""
        params = []
        if target:
            query += " WHERE m.target LIKE ? OR t.hostname LIKE ? OR t.ip LIKE ?"
            params.extend([f"%{target}%"] * 3)
        query += " ORDER BY s.id DESC LIMIT ?"
        params.append(limit)
        with self._connect() as conn:
            return [dict(row) for row in conn.execute(query, params)]

    def get_scan(self, scan_id):
        with self._connect() as conn:
            scan = conn.execute(
                """SELECT s.id, s.timestamp, s.summary, t.hostname,
                          m.target, m.started_at, m.status, m.report_json
                   FROM scans s LEFT JOIN targets t ON t.id=s.target_id
                   LEFT JOIN scan_metadata m ON m.scan_id=s.id WHERE s.id=?""",
                (scan_id,),
            ).fetchone()
            if not scan:
                return None
            result = dict(scan)
            try:
                result["report"] = json.loads(result.pop("report_json") or "{}")
            except (TypeError, ValueError):
                result["report"] = {}
            result["findings"] = [dict(row) for row in conn.execute(
                """SELECT f.id, f.type, f.severity, f.evidence, f.cve_references,
                          d.title, d.finding_status, d.confidence, d.verified, d.cve_id
                   FROM findings f LEFT JOIN finding_details d ON d.finding_id=f.id
                   WHERE f.scan_id=? ORDER BY f.id""", (scan_id,)
            )]
            return result

    def list_assets(self, limit=100):
        limit = max(1, min(int(limit), 500))
        with self._connect() as conn:
            return [dict(row) for row in conn.execute(
                "SELECT * FROM assets ORDER BY last_seen DESC LIMIT ?", (limit,)
            )]

    def compare_scans(self, older_id, newer_id):
        older = self.get_scan(older_id)
        newer = self.get_scan(newer_id)
        if not older or not newer:
            raise ValueError("Both scan IDs must exist.")
        def key(f):
            return (f.get("type"), f.get("title") or f.get("type"),
                    f.get("cve_id") or "", f.get("evidence") or "")
        old = {key(f): f for f in older["findings"]}
        new = {key(f): f for f in newer["findings"]}
        return {
            "older_scan": older_id, "newer_scan": newer_id,
            "target_changed": (older.get("target") or older.get("hostname")) != (newer.get("target") or newer.get("hostname")),
            "new": [new[k] for k in new.keys() - old.keys()],
            "resolved": [old[k] for k in old.keys() - new.keys()],
            "persistent": [new[k] for k in new.keys() & old.keys()],
        }
