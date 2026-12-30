"""DNS-resolving SSRF guard with strict port-scoped Safe Demo Mode allowlist."""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

from adhiksha.schemas.enums import ExecutionMode

DnsResolver = Callable[[str, int], list[str]]

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_ULA_NET = ipaddress.ip_network("fc00::/7")
_METADATA_HOSTNAMES = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
    }
)
_DEMO_DEFAULT_ORIGINS = frozenset(
    {
        ("http", "demo-phish", 8090),
        ("http", "127.0.0.1", 8090),
        ("http", "localhost", 8090),
    }
)
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


class SSRFBlockedError(ValueError):
    """Raised whenever a target URL violates SSRF egress policy."""

    error_code: str = "SSRF_BLOCKED"

    def __init__(self, url: str, reason: str, error_code: str = "SSRF_BLOCKED") -> None:
        self.url = url
        self.reason = reason
        self.error_code = error_code
        super().__init__(f"{error_code}: blocked URL '{url}' ({reason})")


@dataclass(frozen=True)
class SSRFValidationResult:
    url: str
    scheme: str
    hostname: str
    port: int
    resolved_ips: tuple[str, ...]
    allowed_via_demo_allowlist: bool


def _parse_ip_literal(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    candidate = value.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    if not candidate:
        return None
    if "%" in candidate:
        # Reject/flag IPv6 zone-scoped literals as link-local addresses.
        base = candidate.split("%", 1)[0]
        try:
            addr = ipaddress.ip_address(base)
            return addr
        except ValueError:
            return None
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        pass
    # Normalize non-canonical IPv4 literals (decimal, hex, octal, short forms like 127.1).
    try:
        packed = socket.inet_aton(candidate)
        return ipaddress.IPv4Address(packed)
    except OSError:
        return None


def _check_ip_obj(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> tuple[bool, str | None]:
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            blocked, reason = _check_ip_obj(addr.ipv4_mapped)
            if blocked:
                return True, f"ipv6_mapped_{reason}"
            return False, None
        if addr.sixtofour is not None:
            blocked, reason = _check_ip_obj(addr.sixtofour)
            if blocked:
                return True, f"sixtofour_{reason}"
        if addr.teredo is not None:
            for embedded in addr.teredo:
                blocked, reason = _check_ip_obj(embedded)
                if blocked:
                    return True, f"teredo_{reason}"
        if addr in _ULA_NET:
            return True, "ula_private"

    if addr.is_loopback:
        return True, "loopback"
    if addr.is_unspecified:
        return True, "unspecified"
    if addr.is_link_local:
        return True, "link_local_or_metadata"
    if addr.is_multicast:
        return True, "multicast"
    if isinstance(addr, ipaddress.IPv4Address):
        if addr in _CGNAT_NET:
            return True, "cgnat_shared"
        if any(addr in net for net in _RFC1918_NETS):
            return True, "rfc1918_private"
    if addr.is_reserved:
        return True, "reserved"
    if addr.is_private:
        return True, "private_non_global"
    return False, None


def is_ip_blocked(ip_str: str) -> tuple[bool, str | None]:
    """Return (blocked, reason) for canonical and non-canonical IPv4/IPv6 literals."""
    if "%" in ip_str:
        return True, "scoped_ipv6_link_local"
    addr = _parse_ip_literal(ip_str)
    if addr is None:
        return True, "invalid_ip_literal"
    return _check_ip_obj(addr)


def build_demo_allowlist(
    demo_phish_server_url: str | None = None,
) -> frozenset[tuple[str, str, int]]:
    """Build exact (scheme, host, port) allowlist for Safe Demo Mode only."""
    allowed = set(_DEMO_DEFAULT_ORIGINS)
    if demo_phish_server_url and demo_phish_server_url.strip():
        parsed = urlsplit(demo_phish_server_url.strip())
        scheme = parsed.scheme.lower()
        hostname = (parsed.hostname or "").lower().rstrip(".")
        if scheme in {"http", "https"} and hostname:
            try:
                port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
            except ValueError:
                port = None
            if port is not None and 1 <= port <= 65535:
                allowed.add((scheme, hostname, port))
    return frozenset(allowed)


def _default_resolve(hostname: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr:
            ip_val = str(sockaddr[0])
            if ip_val not in ips:
                ips.append(ip_val)
    return ips


def _dedup_preserve_order(items: list[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return tuple(out)


def validate_url_ssrf(
    url: str,
    *,
    execution_mode: ExecutionMode | Literal["demo", "live"] = ExecutionMode.LIVE,
    demo_phish_server_url: str | None = None,
    allowed_schemes: tuple[str, ...] = ("http", "https"),
    resolver: DnsResolver | None = None,
) -> SSRFValidationResult:
    """Validate URL scheme, host, port, and all DNS-resolved IPs against SSRF rules."""
    if not isinstance(url, str) or not url.strip():
        raise SSRFBlockedError(str(url), "empty URL")
    raw_url = url.strip()
    if _CONTROL_CHAR_RE.search(raw_url):
        raise SSRFBlockedError(raw_url, "control character in URL")

    parsed = urlsplit(raw_url)
    scheme = parsed.scheme.lower()
    allowed_scheme_set = {s.lower() for s in allowed_schemes}
    if scheme not in allowed_scheme_set:
        raise SSRFBlockedError(raw_url, f"disallowed scheme '{scheme}'")

    if parsed.username is not None or parsed.password is not None:
        raise SSRFBlockedError(raw_url, "embedded userinfo credentials disallowed")

    raw_host = parsed.hostname
    if not raw_host:
        raise SSRFBlockedError(raw_url, "missing hostname")

    try:
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise SSRFBlockedError(raw_url, "invalid port") from exc
    if not (1 <= port <= 65535):
        raise SSRFBlockedError(raw_url, f"port out of range: {port}")

    hostname = raw_host.lower().rstrip(".")
    if hostname in _METADATA_HOSTNAMES:
        raise SSRFBlockedError(raw_url, f"cloud metadata hostname '{hostname}' blocked")

    mode = execution_mode if isinstance(execution_mode, ExecutionMode) else ExecutionMode(execution_mode.lower())
    resolve_fn = resolver or _default_resolve

    # Exact (scheme, host, port) Safe Demo allowlist (strictly port-scoped, HTTP only by default).
    if mode == ExecutionMode.DEMO:
        allowlist = build_demo_allowlist(demo_phish_server_url)
        if (scheme, hostname, port) in allowlist:
            resolved: list[str] = []
            try:
                resolved = resolve_fn(hostname, port)
            except OSError:
                # Allow offline host execution when demo-phish DNS exists only inside Docker.
                if hostname == "127.0.0.1":
                    resolved = ["127.0.0.1"]
            for ip_val in resolved:
                blocked, reason = is_ip_blocked(ip_val)
                if blocked and reason in {"link_local_or_metadata", "ipv6_mapped_link_local_or_metadata", "unspecified", "multicast", "invalid_ip_literal"}:
                    raise SSRFBlockedError(raw_url, f"demo allowlist target resolved to unsafe IP {ip_val} ({reason})")
            return SSRFValidationResult(
                url=raw_url,
                scheme=scheme,
                hostname=hostname,
                port=port,
                resolved_ips=_dedup_preserve_order(resolved),
                allowed_via_demo_allowlist=True,
            )

    # Check canonical and non-canonical IP literals (decimal, hex, octal, short IPv4, IPv6-mapped).
    if hostname == "localhost" or hostname.endswith(".localhost"):
        raise SSRFBlockedError(raw_url, f"loopback hostname '{hostname}' blocked")

    literal_ip = _parse_ip_literal(hostname)
    if literal_ip is not None:
        canonical_ip = str(literal_ip)
        blocked, reason = is_ip_blocked(hostname)
        if blocked:
            raise SSRFBlockedError(raw_url, f"blocked IP literal {canonical_ip} ({reason})")
        return SSRFValidationResult(
            url=raw_url,
            scheme=scheme,
            hostname=hostname,
            port=port,
            resolved_ips=(canonical_ip,),
            allowed_via_demo_allowlist=False,
        )

    # Resolve hostname and verify every returned IP address is public/global.
    try:
        resolved_list = resolve_fn(hostname, port)
    except OSError as exc:
        raise SSRFBlockedError(raw_url, f"DNS resolution failed for '{hostname}': {exc}") from exc

    resolved_ips = _dedup_preserve_order(resolved_list)
    if not resolved_ips:
        raise SSRFBlockedError(raw_url, f"DNS resolution returned no addresses for '{hostname}'")

    for ip_val in resolved_ips:
        blocked, reason = is_ip_blocked(ip_val)
        if blocked:
            raise SSRFBlockedError(raw_url, f"resolved IP {ip_val} blocked ({reason})")

    return SSRFValidationResult(
        url=raw_url,
        scheme=scheme,
        hostname=hostname,
        port=port,
        resolved_ips=resolved_ips,
        allowed_via_demo_allowlist=False,
    )
