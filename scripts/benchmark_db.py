"""Small, repeatable SQLite workload benchmark for CI and local regression checks."""
import argparse
import tempfile
import time
from pathlib import Path

from omni_vapt.db import DBManager


def benchmark(scans):
    with tempfile.TemporaryDirectory(prefix="omniscan-bench-") as directory:
        database = DBManager(str(Path(directory) / "benchmark.sqlite3"))
        started = time.perf_counter()
        for index in range(scans):
            target = f"asset-{index:05d}.benchmark.invalid"
            database.save_scan(target, f"{index % 7} findings", {"network": [], "web": []})
        insert_seconds = time.perf_counter() - started

        started = time.perf_counter()
        history = database.list_scans(limit=min(scans, 500))
        history_seconds = time.perf_counter() - started

        started = time.perf_counter()
        assets = database.list_assets(limit=min(scans, 500))
        assets_seconds = time.perf_counter() - started

        expected = min(scans, 500)
        if len(history) != expected or len(assets) != expected:
            raise RuntimeError(
                f"Unexpected benchmark result counts: history={len(history)}, assets={len(assets)}, expected={expected}"
            )
        if history_seconds > 10 or assets_seconds > 10 or insert_seconds > 30:
            raise RuntimeError(
                "SQLite performance smoke thresholds exceeded "
                f"(insert={insert_seconds:.3f}s, history={history_seconds:.3f}s, assets={assets_seconds:.3f}s)"
            )
        print(f"SQLite benchmark: {scans} scans/assets")
        print(f"Insert: {insert_seconds:.3f}s ({scans / max(insert_seconds, 1e-9):.1f} scans/s)")
        print(f"History query ({expected} rows): {history_seconds:.3f}s")
        print(f"Asset query ({expected} rows): {assets_seconds:.3f}s")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scans", type=int, default=500)
    args = parser.parse_args()
    if not 10 <= args.scans <= 10000:
        parser.error("--scans must be between 10 and 10000")
    benchmark(args.scans)
