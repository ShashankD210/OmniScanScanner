"""Input validation and conservative scope handling for scan targets."""
import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit


_DNS_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalize_target(value):
    """Return a normalized HTTP(S) target URL and reject ambiguous input."""
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError("Target must be a non-empty URL, IP address, or hostname without surrounding whitespace.")
    if any(ch.isspace() for ch in value):
        raise ValueError("Target must not contain whitespace.")
    if "\\" in value:
        raise ValueError("Target URLs must not contain backslashes.")

    if "://" in value:
        candidate = value
    else:
        try:
            literal_ip = ipaddress.ip_address(value)
            candidate = f"http://[{value}]" if literal_ip.version == 6 else f"http://{value}"
        except ValueError:
            candidate = f"http://{value}"
    parsed = urlsplit(candidate)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only http:// and https:// targets are supported.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Target URLs must not contain embedded credentials.")
    if not parsed.hostname:
        raise ValueError("Target must include a valid hostname or IP address.")
    if parsed.query or parsed.fragment:
        raise ValueError("Target URLs must not include query strings or fragments.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Target contains an invalid port.") from exc
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Target port must be between 1 and 65535.")

    host = parsed.hostname.rstrip(".").lower()
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if re.fullmatch(r"[0-9.]+", host):
            raise ValueError("Ambiguous numeric IP address formats are not supported.")
        try:
            ascii_host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError("Target hostname is invalid.") from exc
        if len(ascii_host) > 253 or not all(_DNS_LABEL.fullmatch(label) for label in ascii_host.split(".")):
            raise ValueError("Target hostname is invalid.")
        host = ascii_host

    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc = f"{netloc}:{port}"
    path = parsed.path.rstrip("/") + "/"
    return urlunsplit((parsed.scheme.lower(), netloc, path, "", ""))


def validate_scope_allowlist(entries):
    """Validate exact host/IP or CIDR allowlist entries."""
    validated = []
    for raw in entries or ():
        if not isinstance(raw, str) or not raw or raw != raw.strip():
            raise ValueError("Allowlist entries must be non-empty and contain no surrounding whitespace.")
        try:
            validated.append(("network", ipaddress.ip_network(raw, strict=False)))
            continue
        except ValueError:
            pass
        try:
            address = ipaddress.ip_address(raw)
            validated.append(("network", ipaddress.ip_network(address.exploded)))
            continue
        except ValueError:
            pass
        host = raw.rstrip(".").lower()
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError(f"Invalid allowlist hostname: {raw}") from exc
        if len(host) > 253 or not all(_DNS_LABEL.fullmatch(label) for label in host.split(".")):
            raise ValueError(f"Invalid allowlist entry: {raw}")
        validated.append(("host", host))
    return validated


def require_target_in_scope(target, allowlist):
    """Require a target to match an explicit hostname or IP/CIDR allowlist."""
    if not allowlist:
        return
    host = urlsplit(normalize_target(target)).hostname.rstrip(".").lower()
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    for kind, value in validate_scope_allowlist(allowlist):
        if kind == "host" and address is None and host == value:
            return
        if kind == "network" and address is not None and address.version == value.version and address in value:
            return
    raise PermissionError(
        f"Target {host!r} is outside the configured allowlist. "
        "Use --allow-target with an exact hostname, IP address, or CIDR containing this literal IP."
    )


def require_authorization(authorized):
    """Require an explicit operator acknowledgement before active scanning."""
    if not authorized:
        raise PermissionError(
            "Active scanning is disabled until you confirm authorization with --authorized."
        )
