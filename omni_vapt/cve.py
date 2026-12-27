"""CVE lookup with bounded retries and a persistent, stale-safe SQLite cache."""
import json
import logging
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import os
import random
import sqlite3
import time
from urllib.parse import quote

import requests

logger = logging.getLogger(__name__)
_RETRYABLE_STATUS = {429, 500, 502, 503, 504}


class CVEDatabase:
    """Manage CVE data from NVD and CIRCL with a 24-hour search cache."""

    def __init__(self, db_path="cve_database.db", cache_hours=24, request_timeout=10,
                 max_retries=3, sleep=time.sleep):
        if cache_hours <= 0:
            raise ValueError("cache_hours must be greater than zero")
        if request_timeout <= 0:
            raise ValueError("request_timeout must be greater than zero")
        self.db_path = db_path
        self.cache_hours = cache_hours
        self.request_timeout = request_timeout
        self.max_retries = max(1, min(int(max_retries), 5))
        self._sleep = sleep
        self.api_key = os.environ.get("NVD_API_KEY")
        self.init_cve_db()

    def init_cve_db(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS cves (
                id INTEGER PRIMARY KEY, cve_id TEXT UNIQUE, product TEXT, vendor TEXT,
                version_start TEXT, version_end TEXT, severity TEXT, cvss_score REAL,
                description TEXT, published_date TEXT, source TEXT,
                last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP)""")
            conn.execute("""CREATE TABLE IF NOT EXISTS cve_references (
                id INTEGER PRIMARY KEY, cve_id TEXT, reference_url TEXT, source TEXT,
                FOREIGN KEY(cve_id) REFERENCES cves(cve_id))""")
            conn.execute("""CREATE TABLE IF NOT EXISTS cve_search_cache (
                id INTEGER PRIMARY KEY, product TEXT, version TEXT, query_results TEXT,
                cached_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)""")
            conn.execute("""DELETE FROM cve_search_cache WHERE id NOT IN (
                SELECT MAX(id) FROM cve_search_cache GROUP BY product, version)""")
            conn.execute("""CREATE UNIQUE INDEX IF NOT EXISTS idx_cve_search_cache_key
                ON cve_search_cache(product, version)""")

    def _request_json(self, url, params=None, source="CVE provider"):
        headers = {"User-Agent": "OmniScan/1.0"}
        if self.api_key and "nvd.nist.gov" in url:
            headers["apiKey"] = self.api_key
        for attempt in range(self.max_retries):
            try:
                response = requests.get(url, params=params, headers=headers, timeout=self.request_timeout)
                try:
                    if response.status_code in _RETRYABLE_STATUS and attempt + 1 < self.max_retries:
                        retry_after = response.headers.get("Retry-After", "")
                        try:
                            delay = float(retry_after)
                        except (TypeError, ValueError):
                            try:
                                retry_at = parsedate_to_datetime(retry_after)
                                if retry_at.tzinfo is None:
                                    retry_at = retry_at.replace(tzinfo=timezone.utc)
                                delay = (retry_at - datetime.now(timezone.utc)).total_seconds()
                            except (TypeError, ValueError, OverflowError):
                                delay = min(8.0, 2 ** attempt) + random.uniform(0, 0.25)
                        delay = min(30.0, max(0.0, delay))
                        logger.warning("%s returned HTTP %s; retrying in %.2fs", source, response.status_code, delay)
                        self._sleep(delay)
                        continue
                    response.raise_for_status()
                    return response.json()
                finally:
                    response.close()
            except (requests.RequestException, ValueError) as exc:
                if attempt + 1 >= self.max_retries:
                    logger.warning("%s request failed after %s attempt(s): %s", source, attempt + 1, type(exc).__name__)
                    return None
                delay = min(8.0, 2 ** attempt) + random.uniform(0, 0.25)
                logger.warning("%s request failed; retrying in %.2fs", source, delay)
                self._sleep(delay)
        return None

    def search_cves(self, product, version=None):
        """Return fresh cached results, falling back to stale data on provider failure."""
        fresh = self._get_cache(product, version)
        if fresh is not None:
            return fresh
        stale = self._get_cache(product, version, allow_expired=True)
        circl = self._search_circl(product, version)
        nvd = self._search_nvd(product, version)
        if stale is not None and (circl is None or nvd is None):
            logger.warning("A CVE provider was unavailable; retaining stale cache entries for %s", product)
            entries = stale + (circl or []) + (nvd or [])
        else:
            entries = (circl or []) + (nvd or [])
        unique = {entry["cve_id"]: entry for entry in entries if entry.get("cve_id")}
        merged = list(unique.values())
        self._cache_results(product, version, merged)
        return merged

    def _search_circl(self, product, version=None):
        url = "https://cve.circl.lu/api/search/" + quote(str(product), safe="")
        data = self._request_json(url, source="CIRCL")
        if data is None:
            return None
        if not isinstance(data, list):
            logger.warning("CIRCL returned an unexpected response shape")
            return None
        results = []
        for item in data:
            cvss = item.get("cvss") or {}
            entry = {
                "cve_id": item.get("id", ""), "product": product,
                "severity": cvss.get("level", "UNKNOWN"), "cvss_score": cvss.get("score", 0),
                "description": item.get("summary", ""), "published_date": item.get("published", ""),
                "source": "CIRCL",
                "references": [ref.get("url", str(ref)) if isinstance(ref, dict) else ref
                               for ref in item.get("references", []) if ref],
            }
            if version and "affected" in item:
                entry["affected_versions"] = item.get("affected", [])
            results.append(entry)
            self._store_cve(entry)
        return results

    def _search_nvd(self, product, version=None):
        params = {"keywordSearch": f"{product} {version}".strip(), "resultsPerPage": 100}
        data = self._request_json("https://services.nvd.nist.gov/rest/json/cves/2.0",
                                  params=params, source="NVD")
        if data is None:
            return None
        results = []
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            metrics = cve.get("metrics", {})
            score, severity = 0, "UNKNOWN"
            for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                values = metrics.get(key) or []
                if values:
                    metric = values[0]
                    cvss = metric.get("cvssData", {})
                    score = cvss.get("baseScore", 0)
                    severity = cvss.get("baseSeverity", severity)
                    break
            descriptions = cve.get("descriptions") or []
            entry = {
                "cve_id": cve.get("id", ""), "product": product, "severity": severity,
                "cvss_score": score,
                "description": descriptions[0].get("value", "") if descriptions else "",
                "published_date": cve.get("published", ""), "source": "NVD",
                "references": [ref.get("url", "") for ref in cve.get("references", [])],
            }
            results.append(entry)
            self._store_cve(entry)
        return results

    def _store_cve(self, entry):
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute("""INSERT OR IGNORE INTO cves
                    (cve_id, product, severity, cvss_score, description, published_date, source)
                    VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (entry.get("cve_id"), entry.get("product"), entry.get("severity"),
                     entry.get("cvss_score"), entry.get("description"),
                     entry.get("published_date"), entry.get("source")))
                for ref in entry.get("references", []):
                    if isinstance(ref, str) and ref:
                        conn.execute("""INSERT OR IGNORE INTO cve_references
                            (cve_id, reference_url, source) VALUES (?, ?, ?)""",
                            (entry.get("cve_id"), ref, entry.get("source")))
        except sqlite3.Error:
            logger.exception("Unable to persist CVE record")

    def _cache_results(self, product, version, results):
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.execute("""INSERT INTO cve_search_cache (product, version, query_results, cached_at)
                    VALUES (?, ?, ?, CURRENT_TIMESTAMP)
                    ON CONFLICT(product, version) DO UPDATE SET
                    query_results=excluded.query_results, cached_at=CURRENT_TIMESTAMP""",
                    (product, version or "", json.dumps(results)))
        except sqlite3.Error:
            logger.exception("Unable to update CVE search cache")

    def _get_cache(self, product, version, allow_expired=False):
        try:
            with sqlite3.connect(self.db_path) as conn:
                if allow_expired:
                    row = conn.execute("""SELECT query_results FROM cve_search_cache
                        WHERE product=? AND version=? ORDER BY cached_at DESC LIMIT 1""",
                        (product, version or "")).fetchone()
                else:
                    row = conn.execute("""SELECT query_results FROM cve_search_cache
                        WHERE product=? AND version=?
                        AND datetime(cached_at) > datetime('now', '-' || ? || ' hours')
                        ORDER BY cached_at DESC LIMIT 1""",
                        (product, version or "", str(self.cache_hours))).fetchone()
            if row:
                try:
                    return json.loads(row[0])
                except (TypeError, json.JSONDecodeError):
                    logger.warning("Ignoring malformed CVE cache entry for %s", product)
        except sqlite3.Error:
            logger.exception("Unable to read CVE search cache")
        return None

    def get_cves_for_version(self, product, version):
        try:
            with sqlite3.connect(self.db_path) as conn:
                rows = conn.execute("""SELECT cve_id, severity, cvss_score, description, published_date
                    FROM cves WHERE product LIKE ? ORDER BY cvss_score DESC""",
                    (f"%{product}%",)).fetchall()
            return [{"cve_id": r[0], "severity": r[1], "cvss_score": r[2],
                     "description": r[3], "published_date": r[4]} for r in rows]
        except sqlite3.Error:
            logger.exception("Unable to query CVE database")
            return []

    def get_db_stats(self):
        try:
            with sqlite3.connect(self.db_path) as conn:
                total = conn.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
                products = conn.execute("SELECT COUNT(DISTINCT product) FROM cves").fetchone()[0]
                nvd = conn.execute("SELECT COUNT(*) FROM cves WHERE source='NVD'").fetchone()[0]
                circl = conn.execute("SELECT COUNT(*) FROM cves WHERE source='CIRCL'").fetchone()[0]
            return {"total_cves": total, "unique_products": products,
                    "nvd_count": nvd, "circl_count": circl}
        except sqlite3.Error:
            logger.exception("Unable to read CVE database statistics")
            return {}
