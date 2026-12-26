"""Validated, bounded path lists for authorized web content discovery."""
from pathlib import Path
import re


_DEFAULT_PATHS = (
    "admin", "config", "db", "backup", "v1", "api",
    "backup.zip", "db.sql", ".git",
)
_INVALID = re.compile(r"[\x00-\x20\x7f?#]")


def validate_path(value):
    """Return a safe relative URL path or raise ValueError."""
    if not isinstance(value, str):
        raise ValueError("Path entries must be strings.")
    path = value.strip().strip("/")
    if not path or len(path) > 128 or _INVALID.search(path) or "\\" in path:
        raise ValueError("Path entries must be non-empty relative paths of at most 128 characters.")
    segments = path.split("/")
    if any(segment in {"", ".", ".."} for segment in segments):
        raise ValueError("Path entries cannot contain empty, '.' or '..' segments.")
    return path


def load_paths(path=None, max_paths=100):
    """Load default or operator-supplied paths with a strict count limit."""
    if not isinstance(max_paths, int) or not 1 <= max_paths <= 1000:
        raise ValueError("Maximum paths must be between 1 and 1000.")
    if path is None:
        candidates = _DEFAULT_PATHS
    else:
        try:
            candidates = Path(path).read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            raise ValueError(f"Could not read wordlist: {exc}") from exc

    result = []
    seen = set()
    for line in candidates:
        entry = line.strip()
        if not entry or entry.startswith("#"):
            continue
        normalized = validate_path(entry)
        if normalized not in seen:
            seen.add(normalized)
            result.append(normalized)
        if len(result) >= max_paths:
            break
    return result
