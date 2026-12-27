"""Target validation, scope enforcement, and DNS-pinned HTTP transport."""
import ipaddress
import re
import socket
from contextlib import contextmanager
from urllib.parse import urlsplit, urlunsplit

from requests.adapters import HTTPAdapter
from urllib3.connection import HTTPConnection, HTTPSConnection
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool
from urllib3.util.connection import create_connection


_DNS_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalize_target(value):
    """Return a normalized HTTP(S) target URL and reject ambiguous input."""
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError("Target must be a non-empty URL, IP address, or hostname without surrounding whitespace.")
    if any(ch.isspace() for ch in value) or "\\\\" in value:
        raise ValueError("Target must not contain whitespace or backslashes.")
    candidate = value if "://" in value else None
    if candidate is None:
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
    if not parsed.hostname or parsed.query or parsed.fragment:
        raise ValueError("Target must include a hostname and must not include query strings or fragments.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Target contains an invalid port.") from exc
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Target port must be between 1 and 65535.")
    host = parsed.hostname.rstrip(".").lower()
    if "%" in host:
        raise ValueError("Scoped IP literals are not supported as scan targets.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if re.fullmatch(r"[0-9.]+", host):
            raise ValueError("Ambiguous numeric IP address formats are not supported.")
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError("Target hostname is invalid.") from exc
        if len(host) > 253 or not all(_DNS_LABEL.fullmatch(label) for label in host.split(".")):
            raise ValueError("Target hostname is invalid.")
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc = f"{netloc}:{port}"
    return urlunsplit((parsed.scheme.lower(), netloc, parsed.path.rstrip("/") + "/", "", ""))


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


def resolve_target_addresses(target):
    """Resolve all A/AAAA results once; callers must connect to a returned IP."""
    parsed = urlsplit(normalize_target(target))
    host = parsed.hostname
    try:
        address = ipaddress.ip_address(host)
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        return [address]
    except ValueError:
        try:
            results = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80),
                                         type=socket.SOCK_STREAM)
        except OSError as exc:
            raise PermissionError(f"Unable to resolve target hostname {host!r}.") from exc
        addresses = []
        for result in results:
            address = ipaddress.ip_address(result[4][0].split("%", 1)[0])
            if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
                address = address.ipv4_mapped
            if address not in addresses:
                addresses.append(address)
        if not addresses:
            raise PermissionError(f"Target hostname {host!r} did not resolve to usable addresses.")
        return addresses


def require_target_in_scope(target, allowlist):
    """Require exact hostname/IP/CIDR authorization and reject unsafe DNS answers."""
    if not allowlist:
        return
    host = urlsplit(normalize_target(target)).hostname.rstrip(".").lower()
    try:
        literal = ipaddress.ip_address(host)
        if isinstance(literal, ipaddress.IPv6Address) and literal.ipv4_mapped:
            literal = literal.ipv4_mapped
    except ValueError:
        literal = None
    entries = validate_scope_allowlist(allowlist)
    host_match = any(kind == "host" and literal is None and host == value for kind, value in entries)
    networks = [value for kind, value in entries if kind == "network"]
    if literal is not None:
        if not any(literal.version == net.version and literal in net for net in networks):
            raise PermissionError(f"Target {host!r} is outside the configured allowlist.")
        return
    if not host_match and not networks:
        raise PermissionError(f"Target {host!r} is outside the configured allowlist.")
    addresses = resolve_target_addresses(target)
    if networks:
        if not all(any(addr.version == net.version and addr in net for net in networks) for addr in addresses):
            raise PermissionError(f"One or more resolved addresses for {host!r} are outside the configured CIDR allowlist.")
    elif not all(addr.is_global for addr in addresses):
        raise PermissionError(
            f"Hostname {host!r} resolves to a non-public address. Add an explicit matching IP/CIDR "
            "allowlist entry as well as the hostname if this internal target is authorized."
        )


class _PinnedHTTPConnection(HTTPConnection):
    def __init__(self, *args, pinned_ip=None, **kwargs):
        self.pinned_ip = pinned_ip
        super().__init__(*args, **kwargs)

    def _new_conn(self):
        return create_connection(
            (self.pinned_ip, self.port), self.timeout,
            source_address=self.source_address, socket_options=self.socket_options,
        )


class _PinnedHTTPSConnection(HTTPSConnection):
    def __init__(self, *args, pinned_ip=None, **kwargs):
        self.pinned_ip = pinned_ip
        super().__init__(*args, **kwargs)

    def _new_conn(self):
        return create_connection(
            (self.pinned_ip, self.port), self.timeout,
            source_address=self.source_address, socket_options=self.socket_options,
        )


class _PinnedHTTPPool(HTTPConnectionPool):
    ConnectionCls = _PinnedHTTPConnection


class _PinnedHTTPSPool(HTTPSConnectionPool):
    ConnectionCls = _PinnedHTTPSConnection


class _PinnedAdapter(HTTPAdapter):
    """Connect to a validated IP while retaining hostname-based Host/SNI/cert checks."""

    def __init__(self, pinned_ip):
        self.pinned_ip = str(pinned_ip)
        super().__init__(max_retries=0)

    def get_connection(self, url, proxies=None):
        if proxies:
            raise ValueError("Proxy routing is not supported for DNS-pinned scan requests.")
        parsed = urlsplit(url)
        pool_type = _PinnedHTTPSPool if parsed.scheme == "https" else _PinnedHTTPPool
        return pool_type(
            host=parsed.hostname,
            port=parsed.port or (443 if parsed.scheme == "https" else 80),
            pinned_ip=self.pinned_ip,
            maxsize=1,
            block=True,
        )

    def get_connection_with_tls_context(self, request, verify, proxies=None, cert=None):
        # Requests 2.32+ uses this hook; delegate to the pinned pool rather than PoolManager DNS.
        return self.get_connection(request.url, proxies)


@contextmanager
def pinned_get(url, timeout=5, allowlist=None, **kwargs):
    """Issue one non-redirecting request pinned to an authorized DNS answer."""
    import requests

    normalized = normalize_target(url)
    base = urlsplit(normalized)
    # Preserve the supplied path while using the canonical authority.
    raw = urlsplit(url)
    normalized_url = urlunsplit((base.scheme, base.netloc, raw.path or "/", raw.query, raw.fragment))
    require_target_in_scope(normalized_url, allowlist or [])
    addresses = resolve_target_addresses(normalized_url)
    if allowlist:
        entries = validate_scope_allowlist(allowlist)
        networks = [value for kind, value in entries if kind == "network"]
        if networks and not all(any(addr.version == net.version and addr in net for net in networks) for addr in addresses):
            raise PermissionError("A resolved target address is outside the configured CIDR allowlist.")
        if not networks and not all(addr.is_global for addr in addresses):
            raise PermissionError("Hostname resolves to a non-public address without an explicit CIDR allowlist.")
    session = requests.Session()
    session.trust_env = False  # Environment proxies would bypass the validated destination pin.
    adapter = _PinnedAdapter(addresses[0])
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    try:
        response = session.get(
            normalized_url, timeout=timeout, allow_redirects=False,
            stream=True, **kwargs,
        )
        try:
            yield response
        finally:
            response.close()
    finally:
        session.close()


def require_authorization(authorized):
    """Require an explicit operator acknowledgement before active scanning."""
    if not authorized:
        raise PermissionError("Active scanning is disabled until you confirm authorization with --authorized.")
