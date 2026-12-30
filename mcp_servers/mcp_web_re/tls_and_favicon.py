"""SSRF-guarded redirect fetcher, non-HTTP TLS cert extractor, and Shodan MMH3 favicon hasher."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import socket
import ssl
from collections.abc import Callable
from dataclasses import dataclass
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx
import mmh3
from cryptography import x509
from cryptography.hazmat.primitives import hashes

from adhiksha.schemas.enums import ExecutionMode, ProviderMode
from adhiksha.security.ssrf_guard import DnsResolver, SSRFBlockedError, validate_url_ssrf

MAX_FAVICON_BYTES = 2_097_152  # 2 MiB hard cap
MAX_DETONATION_HTML_BYTES = 5_242_880  # 5 MiB hard cap
MAX_REDIRECT_HOPS = 10
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_SAFE_HEADER_ALLOWLIST = frozenset(
    {
        "content-type",
        "content-length",
        "location",
        "server",
        "x-powered-by",
        "etag",
        "last-modified",
        "content-security-policy",
        "x-frame-options",
        "strict-transport-security",
        "referrer-policy",
        "x-content-type-options",
    }
)

TlsCertFetcher = Callable[[str, int, tuple[str, ...], float], tuple[bytes, str | None, str | None]]


class FaviconFetchError(RuntimeError):
    """Raised when favicon retrieval exceeds size/redirect caps or fails validation."""

    def __init__(self, error_code: str, message: str) -> None:
        self.error_code = error_code
        super().__init__(message)


@dataclass(frozen=True)
class SafeHttpResponse:
    final_url: str
    status_code: int
    headers: dict[str, str]
    body: bytes
    redirect_chain: list[dict[str, Any]]
    egress_hosts_logged: list[str]


class _FaviconLinkParser(HTMLParser):
    """Minimal stdlib HTML parser extracting <link rel='icon' href='...'> candidates."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.icon_hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "link":
            return
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        rel = attr_map.get("rel", "").lower()
        href = attr_map.get("href", "").strip()
        if href and any(tok in rel.split() for tok in ("icon", "shortcut")):
            self.icon_hrefs.append(href)


def _extract_headers_subset(headers: httpx.Headers) -> dict[str, str]:
    subset: dict[str, str] = {}
    for key, value in headers.items():
        lowered = key.lower()
        if lowered in _SAFE_HEADER_ALLOWLIST:
            subset[lowered] = value[:256]
    return subset


def _parse_content_length(headers: httpx.Headers) -> int | None:
    raw = headers.get("content-length")
    if raw is None:
        return None
    try:
        parsed = int(raw.strip())
    except ValueError:
        return None
    return parsed if parsed >= 0 else None


async def safe_http_get_with_redirects(
    url: str,
    *,
    execution_mode: str = "demo",
    max_bytes: int = MAX_DETONATION_HTML_BYTES,
    max_hops: int = MAX_REDIRECT_HOPS,
    timeout_s: float = 15.0,
    demo_phish_server_url: str | None = None,
    resolver: DnsResolver | None = None,
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> SafeHttpResponse:
    """Fetch URL with follow_redirects=False, SSRF check on every hop, and bounded body read."""
    current_url = url
    redirect_chain: list[dict[str, Any]] = []
    egress_hosts: list[str] = []
    seen_hosts: set[str] = set()

    client_kwargs: dict[str, Any] = {
        "follow_redirects": False,
        "timeout": httpx.Timeout(timeout_s),
    }
    if http_transport is not None:
        client_kwargs["transport"] = http_transport
        client_kwargs["trust_env"] = False
    else:
        client_kwargs["trust_env"] = True

    mode = ExecutionMode(execution_mode.lower())
    async with httpx.AsyncClient(**client_kwargs) as client:
        for hop_index in range(max_hops + 1):
            validation = await asyncio.to_thread(
                validate_url_ssrf,
                current_url,
                execution_mode=mode,
                demo_phish_server_url=demo_phish_server_url,
                resolver=resolver,
            )
            if validation.hostname not in seen_hosts:
                seen_hosts.add(validation.hostname)
                egress_hosts.append(validation.hostname)
            remote_ip = validation.resolved_ips[0] if validation.resolved_ips else None

            async with client.stream(
                "GET",
                current_url,
                headers={"User-Agent": "ADHIKSHA-StaticFetcher/1.0"},
            ) as response:
                status_code = response.status_code
                headers_subset = _extract_headers_subset(response.headers)
                location = response.headers.get("location")

                if status_code in _REDIRECT_STATUSES and location:
                    redirect_chain.append(
                        {
                            "hop_index": hop_index,
                            "url": current_url,
                            "status_code": status_code,
                            "location": location,
                            "remote_ip": remote_ip,
                            "headers_subset": headers_subset,
                        }
                    )
                    if hop_index >= max_hops:
                        raise FaviconFetchError(
                            "MAX_REDIRECTS_EXCEEDED",
                            f"Exceeded maximum redirect hops ({max_hops}) from '{url}'",
                        )
                    current_url = urljoin(current_url, location.strip())
                    continue

                content_length = _parse_content_length(response.headers)
                if content_length is not None and content_length > max_bytes:
                    raise FaviconFetchError(
                        "RESPONSE_TOO_LARGE",
                        f"Content-Length {content_length} exceeds cap of {max_bytes} bytes",
                    )

                chunks: list[bytes] = []
                total = 0
                async for chunk in response.aiter_bytes():
                    total += len(chunk)
                    if total > max_bytes:
                        raise FaviconFetchError(
                            "RESPONSE_TOO_LARGE",
                            f"Response body exceeded cap of {max_bytes} bytes",
                        )
                    chunks.append(chunk)

                lowered_headers = {k.lower(): v for k, v in response.headers.items()}
                redirect_chain.append(
                    {
                        "hop_index": hop_index,
                        "url": current_url,
                        "status_code": status_code,
                        "location": None,
                        "remote_ip": remote_ip,
                        "headers_subset": headers_subset,
                    }
                )
                return SafeHttpResponse(
                    final_url=current_url,
                    status_code=status_code,
                    headers=lowered_headers,
                    body=b"".join(chunks),
                    redirect_chain=redirect_chain,
                    egress_hosts_logged=egress_hosts,
                )

    raise FaviconFetchError("MAX_REDIRECTS_EXCEEDED", f"Exceeded redirect limit for '{url}'")


def _default_tls_fetch(
    hostname: str,
    port: int,
    resolved_ips: tuple[str, ...],
    timeout_s: float,
) -> tuple[bytes, str | None, str | None]:
    """Perform a pure non-HTTP TLS handshake directly against a validated IP literal."""
    if not resolved_ips:
        raise SSRFBlockedError(f"https://{hostname}:{port}/", "no validated IP for TLS handshake")
    target_ip = resolved_ips[0]

    # CERT_NONE is intentional for phishing RE so expired/self-signed certs can still be inspected.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    with socket.create_connection((target_ip, port), timeout=timeout_s) as raw_sock:
        raw_sock.settimeout(timeout_s)
        with context.wrap_socket(raw_sock, server_hostname=hostname) as tls_sock:
            der_bytes = tls_sock.getpeercert(binary_form=True)
            if not der_bytes:
                raise RuntimeError("Peer did not present a TLS certificate")
            tls_version = tls_sock.version()
            cipher = tls_sock.cipher()
            cipher_suite = cipher[0] if cipher else None
            return der_bytes, tls_version, cipher_suite


def _parse_x509_der(
    der_bytes: bytes,
    tls_version: str | None,
    cipher_suite: str | None,
) -> dict[str, Any]:
    cert = x509.load_der_x509_certificate(der_bytes)
    san_list: list[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        san_list = [str(name) for name in san_ext.value.get_values_for_type(x509.DNSName)]
        san_list.extend(str(ip) for ip in san_ext.value.get_values_for_type(x509.IPAddress))
    except x509.ExtensionNotFound:
        san_list = []

    return {
        "issuer": cert.issuer.rfc4514_string(),
        "subject": cert.subject.rfc4514_string(),
        "san_list": san_list,
        "serial_hex": format(cert.serial_number, "x"),
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
        "tls_version": tls_version,
        "cipher_suite": cipher_suite,
    }


async def extract_tls_certificate(
    url: str,
    *,
    execution_mode: str = "demo",
    timeout_s: float = 10.0,
    demo_phish_server_url: str | None = None,
    resolver: DnsResolver | None = None,
    tls_fetcher: TlsCertFetcher | None = None,
) -> tuple[dict[str, Any], list[str], ProviderMode]:
    """Validate SSRF and extract X.509 metadata over non-HTTP TLS (or warn cleanly for HTTP)."""
    mode = ExecutionMode(execution_mode.lower())
    validation = await asyncio.to_thread(
        validate_url_ssrf,
        url,
        execution_mode=mode,
        demo_phish_server_url=demo_phish_server_url,
        resolver=resolver,
    )

    if validation.scheme == "http":
        provider_mode = (
            ProviderMode.DEMO_FIXTURE
            if validation.allowed_via_demo_allowlist or mode == ExecutionMode.DEMO
            else ProviderMode.LIVE
        )
        empty_cert: dict[str, Any] = {
            "issuer": None,
            "subject": None,
            "san_list": [],
            "serial_hex": None,
            "not_before": None,
            "not_after": None,
            "sha256_fingerprint": None,
            "tls_version": None,
            "cipher_suite": None,
        }
        return empty_cert, ["plain_http_no_tls"], provider_mode

    fetcher = tls_fetcher or _default_tls_fetch
    der_bytes, tls_version, cipher_suite = await asyncio.to_thread(
        fetcher,
        validation.hostname,
        validation.port,
        validation.resolved_ips,
        timeout_s,
    )
    cert_data = _parse_x509_der(der_bytes, tls_version, cipher_suite)
    provider_mode = (
        ProviderMode.DEMO_FIXTURE
        if tls_fetcher is not None and mode == ExecutionMode.DEMO
        else ProviderMode.LIVE
    )
    return cert_data, [], provider_mode


def compute_shodan_mmh3(raw_bytes: bytes) -> int:
    """Compute canonical Shodan-compatible signed 32-bit MMH3 hash over MIME-wrapped base64."""
    encoded = base64.encodebytes(raw_bytes)
    return int(mmh3.hash(encoded, seed=0, signed=True))


async def compute_favicon_mmh3(
    url: str,
    *,
    execution_mode: str = "demo",
    max_bytes: int = MAX_FAVICON_BYTES,
    max_hops: int = MAX_REDIRECT_HOPS,
    timeout_s: float = 10.0,
    demo_phish_server_url: str | None = None,
    resolver: DnsResolver | None = None,
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[dict[str, Any], list[str], ProviderMode]:
    """Fetch favicon (accepting image/svg+xml at .ico) with SSRF guard and 2 MB cap."""
    mode = ExecutionMode(execution_mode.lower())
    warnings: list[str] = []
    try:
        resp = await safe_http_get_with_redirects(
            url,
            execution_mode=mode.value,
            max_bytes=max_bytes,
            max_hops=max_hops,
            timeout_s=timeout_s,
            demo_phish_server_url=demo_phish_server_url,
            resolver=resolver,
            http_transport=http_transport,
        )
    except FaviconFetchError as exc:
        if exc.error_code == "RESPONSE_TOO_LARGE":
            raise FaviconFetchError("FAVICON_TOO_LARGE", str(exc)) from exc
        raise

    content_type = resp.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    parsed_path = urlsplit(resp.final_url).path.lower()

    is_html_page = content_type in {"text/html", "application/xhtml+xml"} and not parsed_path.endswith(
        ".ico"
    )
    if is_html_page:
        parser = _FaviconLinkParser()
        parser.feed(resp.body.decode("utf-8", errors="replace"))
        candidate_href = parser.icon_hrefs[0] if parser.icon_hrefs else "/favicon.ico"
        favicon_target = urljoin(resp.final_url, candidate_href)
        try:
            resp = await safe_http_get_with_redirects(
                favicon_target,
                execution_mode=mode.value,
                max_bytes=max_bytes,
                max_hops=max_hops,
                timeout_s=timeout_s,
                demo_phish_server_url=demo_phish_server_url,
                resolver=resolver,
                http_transport=http_transport,
            )
        except FaviconFetchError as exc:
            if exc.error_code == "RESPONSE_TOO_LARGE":
                raise FaviconFetchError("FAVICON_TOO_LARGE", str(exc)) from exc
            raise
        content_type = resp.headers.get("content-type", "").split(";", 1)[0].strip().lower()

    if resp.status_code != 200 or not resp.body:
        warnings.append(f"favicon_http_status_{resp.status_code}")
        provider_mode = ProviderMode.DEMO_FIXTURE if mode == ExecutionMode.DEMO else ProviderMode.LIVE
        return (
            {
                "favicon_url": resp.final_url,
                "http_status": resp.status_code,
                "content_type": content_type,
                "byte_length": len(resp.body),
                "sha256": hashlib.sha256(resp.body).hexdigest(),
                "mmh3_32_signed": None,
            },
            warnings,
            provider_mode,
        )

    if content_type and not (
        content_type.startswith("image/")
        or content_type == "application/octet-stream"
        or content_type == "text/xml"
    ):
        warnings.append(f"unexpected_favicon_content_type:{content_type}")

    mmh3_val = compute_shodan_mmh3(resp.body)
    provider_mode = ProviderMode.DEMO_FIXTURE if mode == ExecutionMode.DEMO else ProviderMode.LIVE
    return (
        {
            "favicon_url": resp.final_url,
            "http_status": resp.status_code,
            "content_type": content_type,
            "byte_length": len(resp.body),
            "sha256": hashlib.sha256(resp.body).hexdigest(),
            "mmh3_32_signed": mmh3_val,
        },
        warnings,
        provider_mode,
    )
