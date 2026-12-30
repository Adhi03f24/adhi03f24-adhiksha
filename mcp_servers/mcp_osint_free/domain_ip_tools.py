"""Domain, RDAP/WHOIS, DNS/crt.sh, and IP Geo/ASN OSINT tools plus shared safe HTTP helpers."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import re
import time
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import quote, urljoin, urlsplit

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx

from adhiksha.schemas.enums import ExecutionMode, IOCType, ProviderMode
from adhiksha.security.ioc_validator import validate_ioc
from adhiksha.security.secret_redactor import redact_secrets
from adhiksha.security.ssrf_guard import DnsResolver, SSRFBlockedError, validate_url_ssrf
from mcp_servers.common.envelope import (
    ToolEnvelope,
    build_envelope,
    error_envelope,
    load_demo_dataset,
)

DnsQueryFn = Callable[[str, str], Awaitable[list[str]]]
WhoisLookupFn = Callable[[str], dict[str, Any]]
MmdbLookupFn = Callable[[str, Path], dict[str, Any]]

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_SENSITIVE_HEADERS = frozenset({"authorization", "x-apikey", "key", "api-key", "tron-pro-api-key"})
_CTRL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")

_CDN_PATTERNS: tuple[tuple[str, str], ...] = (
    ("cloudflare", "Cloudflare"),
    ("akamai", "Akamai"),
    ("edgesuite", "Akamai"),
    ("edgekey", "Akamai"),
    ("cloudfront", "AWS CloudFront"),
    ("fastly", "Fastly"),
    ("azureedge", "Azure Front Door/CDN"),
    ("trafficmanager", "Azure Traffic Manager"),
    ("incapsula", "Imperva"),
    ("imperva", "Imperva"),
    ("sucuri", "Sucuri"),
    ("stackpath", "StackPath"),
)

_CLOUD_ORG_KEYWORDS: tuple[str, ...] = (
    "cloudflare",
    "amazon",
    "aws",
    "google cloud",
    "google llc",
    "microsoft",
    "azure",
    "fastly",
    "akamai",
    "digitalocean",
    "linode",
    "vultr",
    "ovh",
    "hetzner",
    "oracle cloud",
)

_BULLETPROOF_RISK_KEYWORDS: tuple[str, ...] = (
    "bulletproof",
    "offshore-host",
    "bph",
)

_DNS_RECORD_TYPES: tuple[str, ...] = ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA")


def parse_execution_mode(execution_mode: str) -> ExecutionMode | None:
    """Parse execution_mode string into ExecutionMode enum, returning None if invalid."""
    if not isinstance(execution_mode, str):
        return None
    try:
        return ExecutionMode(execution_mode.strip().lower())
    except ValueError:
        return None


def scrub_exact(text: str, secret_values: Sequence[str] = (), *, placeholder: str = "[REDACTED]") -> str:
    """Remove exact secret literals (and URL-encoded forms) plus pattern-matched secrets."""
    cleaned = text
    for secret in secret_values:
        if not secret:
            continue
        variants = {secret, quote(secret, safe="")}
        if secret.startswith("bot") and len(secret) > 3:
            bare = secret[3:]
            variants.add(bare)
            variants.add(quote(bare, safe=""))
        else:
            prefixed = f"bot{secret}"
            variants.add(prefixed)
            variants.add(quote(prefixed, safe=""))
        # Replace longest variants first so partial substrings never remain.
        for variant in sorted(variants, key=len, reverse=True):
            if variant and variant in cleaned:
                cleaned = cleaned.replace(variant, placeholder)
    redacted, _ = redact_secrets(cleaned)
    return redacted


def _origin_tuple(url: str) -> tuple[str, str, int]:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower().rstrip(".")
    port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    return (scheme, host, port)


class SafeHTTPStatusError(RuntimeError):
    """Raised on non-2xx responses with secret-scrubbed message and status metadata."""

    def __init__(self, status_code: int, message: str, *, body_excerpt: str = "") -> None:
        self.status_code = status_code
        self.body_excerpt = body_excerpt
        super().__init__(message)


async def safe_http_get_json(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, str | int] | None = None,
    timeout_s: float = 10.0,
    max_redirects: int = 3,
    max_bytes: int = 2_097_152,
    transport: httpx.AsyncBaseTransport | None = None,
    ssrf_resolver: DnsResolver | None = None,
    execution_mode: ExecutionMode = ExecutionMode.LIVE,
    scrub_values: Sequence[str] = (),
    allowed_schemes: tuple[str, ...] = ("http", "https"),
) -> tuple[Any, dict[str, str], str]:
    """Perform an SSRF-checked GET request returning (parsed_json, headers, final_url)."""
    current_url = url
    if params:
        current_url = str(httpx.URL(url).copy_merge_params(params))

    req_headers = dict(headers or {})
    initial_origin = _origin_tuple(current_url)

    async with httpx.AsyncClient(
        transport=transport,
        follow_redirects=False,
        timeout=httpx.Timeout(timeout_s),
    ) as client:
        for hop in range(max_redirects + 1):
            try:
                validate_url_ssrf(
                    current_url,
                    execution_mode=execution_mode,
                    allowed_schemes=allowed_schemes,
                    resolver=ssrf_resolver,
                )
            except SSRFBlockedError as exc:
                safe_url = scrub_exact(exc.url, scrub_values)
                safe_reason = scrub_exact(exc.reason, scrub_values)
                raise SSRFBlockedError(safe_url, safe_reason, error_code=exc.error_code) from exc

            try:
                async with client.stream("GET", current_url, headers=req_headers) as response:
                    if response.status_code in _REDIRECT_STATUSES:
                        if hop >= max_redirects:
                            raise SafeHTTPStatusError(
                                response.status_code,
                                f"Too many redirects (>{max_redirects}) for {scrub_exact(current_url, scrub_values)}",
                            )
                        location = response.headers.get("location", "").strip()
                        if not location:
                            raise SafeHTTPStatusError(
                                response.status_code,
                                f"Redirect without Location header from {scrub_exact(current_url, scrub_values)}",
                            )
                        next_url = urljoin(current_url, location)
                        if _origin_tuple(next_url) != initial_origin:
                            req_headers = {
                                k: v for k, v in req_headers.items() if k.lower() not in _SENSITIVE_HEADERS
                            }
                        current_url = next_url
                        continue

                    chunks: list[bytes] = []
                    total = 0
                    async for chunk in response.aiter_bytes():
                        total += len(chunk)
                        if total > max_bytes:
                            raise ValueError(f"Response exceeded maximum size limit ({max_bytes} bytes)")
                        chunks.append(chunk)
                    raw_bytes = b"".join(chunks)

                    if response.status_code >= 400:
                        excerpt = scrub_exact(raw_bytes[:300].decode("utf-8", errors="replace"), scrub_values)
                        raise SafeHTTPStatusError(
                            response.status_code,
                            f"HTTP {response.status_code} from {scrub_exact(current_url, scrub_values)}",
                            body_excerpt=excerpt,
                        )

                    try:
                        payload = json.loads(raw_bytes.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                        raise ValueError(
                            f"Invalid JSON response from {scrub_exact(current_url, scrub_values)}: "
                            f"{scrub_exact(str(exc), scrub_values)}"
                        ) from exc
                    resp_headers = {k.lower(): v for k, v in response.headers.items()}
                    return payload, resp_headers, current_url
            except (SSRFBlockedError, SafeHTTPStatusError, ValueError):
                raise
            except httpx.HTTPError as exc:
                raise RuntimeError(scrub_exact(f"HTTP request failed: {exc}", scrub_values)) from exc

    raise RuntimeError(f"Exceeded redirect limit for {scrub_exact(url, scrub_values)}")


def _extract_vcard_field(entity: dict[str, Any], field_name: str) -> str | None:
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
        return None
    for entry in vcard[1]:
        if isinstance(entry, list) and len(entry) >= 4 and str(entry[0]).lower() == field_name:
            value = entry[3]
            if isinstance(value, str) and value.strip():
                return value.strip()
            if isinstance(value, list):
                joined = ", ".join(str(part).strip() for part in value if str(part).strip())
                if joined:
                    return joined
    return None


def _parse_rdap_payload(payload: dict[str, Any]) -> dict[str, Any]:
    registrar: str | None = None
    registrant_country: str | None = payload.get("country") if isinstance(payload.get("country"), str) else None
    abuse_email: str | None = None
    privacy_protected = bool(payload.get("redacted"))

    def _walk_entities(entities: Any) -> None:
        nonlocal registrar, registrant_country, abuse_email, privacy_protected
        if not isinstance(entities, list):
            return
        for ent in entities:
            if not isinstance(ent, dict):
                continue
            roles = [str(r).lower() for r in ent.get("roles", []) if isinstance(r, str)]
            fn_val = _extract_vcard_field(ent, "fn")
            if "registrar" in roles and not registrar:
                registrar = fn_val or (str(ent["handle"]) if ent.get("handle") else None)
            if "registrant" in roles:
                if fn_val and any(
                    kw in fn_val.lower() for kw in ("privacy", "redacted", "whoisguard", "withheld", "proxy")
                ):
                    privacy_protected = True
                if not registrant_country:
                    adr_val = _extract_vcard_field(ent, "adr")
                    if adr_val:
                        parts = [p.strip() for p in adr_val.split(",") if p.strip()]
                        if parts and len(parts[-1]) == 2:
                            registrant_country = parts[-1].upper()
            if "abuse" in roles and not abuse_email:
                abuse_email = _extract_vcard_field(ent, "email")
            _walk_entities(ent.get("entities"))

    _walk_entities(payload.get("entities"))

    created_at: str | None = None
    updated_at: str | None = None
    expires_at: str | None = None
    for event in payload.get("events", []):
        if not isinstance(event, dict):
            continue
        action = str(event.get("eventAction", "")).lower()
        date_val = event.get("eventDate")
        if not isinstance(date_val, str):
            continue
        if action == "registration" and not created_at:
            created_at = date_val
        elif action in {"last changed", "last update of rdap database"} and not updated_at:
            updated_at = date_val
        elif action == "expiration" and not expires_at:
            expires_at = date_val

    nameservers = [
        str(ns["ldhName"]).lower().rstrip(".")
        for ns in payload.get("nameservers", [])
        if isinstance(ns, dict) and ns.get("ldhName")
    ]
    status = [str(s) for s in payload.get("status", []) if isinstance(s, str)]

    return {
        "registrar": registrar,
        "created_at": created_at,
        "updated_at": updated_at,
        "expires_at": expires_at,
        "nameservers": nameservers,
        "status": status,
        "registrant_country": registrant_country,
        "privacy_protected": privacy_protected,
        "abuse_email": abuse_email,
    }


def _iso_or_none(value: Any) -> str | None:
    if isinstance(value, list):
        value = value[0] if value else None
    if value is None:
        return None
    if hasattr(value, "isoformat"):
        return str(value.isoformat())
    return str(value)


def _default_whois_lookup(domain: str) -> dict[str, Any]:
    import whois  # python-whois (optional sync fallback run in worker thread)

    res = whois.whois(domain)
    emails = res.get("emails")
    abuse_email: str | None = None
    if isinstance(emails, list):
        abuse_candidates = [str(e) for e in emails if "abuse" in str(e).lower()]
        abuse_email = abuse_candidates[0] if abuse_candidates else (str(emails[0]) if emails else None)
    elif isinstance(emails, str):
        abuse_email = emails

    ns_raw = res.get("name_servers") or []
    nameservers = [str(ns).lower().rstrip(".") for ns in (ns_raw if isinstance(ns_raw, list) else [ns_raw])]
    status_raw = res.get("status") or []
    status = [str(s) for s in (status_raw if isinstance(status_raw, list) else [status_raw])]

    return {
        "registrar": str(res["registrar"]) if res.get("registrar") else None,
        "created_at": _iso_or_none(res.get("creation_date")),
        "updated_at": _iso_or_none(res.get("updated_date")),
        "expires_at": _iso_or_none(res.get("expiration_date")),
        "nameservers": sorted(set(nameservers)),
        "status": status,
        "registrant_country": str(res["country"]) if res.get("country") else None,
        "privacy_protected": bool(
            res.get("org") and "privacy" in str(res.get("org")).lower()
        ),
        "abuse_email": abuse_email,
    }


async def whois_rdap_lookup(
    target: str,
    execution_mode: str = "demo",
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    ssrf_resolver: DnsResolver | None = None,
    whois_fallback: WhoisLookupFn | None = None,
) -> ToolEnvelope:
    """Look up WHOIS/RDAP registration metadata for a domain or IP address."""
    started = time.monotonic()
    tool_name = "osint_whois_rdap_lookup"
    mode = parse_execution_mode(execution_mode)
    if mode is None:
        return error_envelope(
            tool_name=tool_name,
            error_code="INVALID_EXECUTION_MODE",
            message=f"Unsupported execution_mode: {execution_mode}",
            provider_mode=ProviderMode.UNCONFIGURED,
            started_at=started,
            tainted=True,
        )

    cleaned = (target or "").strip()
    if not cleaned or _CTRL_CHAR_RE.search(cleaned):
        return error_envelope(
            tool_name=tool_name,
            error_code="INVALID_TARGET",
            message="Target domain or IP is empty or contains control characters",
            provider_mode=ProviderMode.DEMO_FIXTURE if mode == ExecutionMode.DEMO else ProviderMode.LIVE,
            started_at=started,
            tainted=True,
        )

    is_ip = False
    normalized_target: str
    try:
        normalized_target = str(ipaddress.ip_address(cleaned))
        is_ip = True
    except ValueError:
        validated = validate_ioc(IOCType.DOMAIN, cleaned, execution_mode=mode)
        if validated is None:
            return error_envelope(
                tool_name=tool_name,
                error_code="INVALID_TARGET",
                message=f"Invalid domain or IP target for {mode.value} mode: {cleaned}",
                provider_mode=ProviderMode.DEMO_FIXTURE if mode == ExecutionMode.DEMO else ProviderMode.LIVE,
                started_at=started,
                tainted=True,
            )
        normalized_target = validated.normalized_value

    if mode == ExecutionMode.DEMO:
        dataset = load_demo_dataset()
        rdap_map = dataset.get("rdap_whois", {})
        if isinstance(rdap_map, dict) and normalized_target in rdap_map:
            record = dict(rdap_map[normalized_target])
            return build_envelope(
                tool_name=tool_name,
                data=record,
                provider_mode=ProviderMode.DEMO_FIXTURE,
                tainted=True,
                started_at=started,
            )
        mock_data = {
            "registrar": "Demo Mock Registrar (Synthetic Fallback)",
            "created_at": "2026-11-01T00:00:00Z",
            "updated_at": "2026-12-01T00:00:00Z",
            "expires_at": "2027-11-01T00:00:00Z",
            "nameservers": ["ns1.demodns.invalid", "ns2.demodns.invalid"],
            "status": ["clientTransferProhibited"],
            "registrant_country": "IN",
            "privacy_protected": True,
            "abuse_email": "abuse@demoregistrar.invalid",
        }
        return build_envelope(
            tool_name=tool_name,
            data=mock_data,
            provider_mode=ProviderMode.MOCK,
            tainted=True,
            started_at=started,
            warnings=[
                f"Target '{normalized_target}' not found in syndicate_demo_dataset.json rdap_whois; returned synthetic MOCK record"
            ],
        )

    # Live mode: IANA RDAP first, python-whois fallback for domains.
    rdap_kind = "ip" if is_ip else "domain"
    rdap_url = f"https://rdap.org/{rdap_kind}/{quote(normalized_target, safe='')}"
    warnings: list[str] = []
    try:
        payload, _headers, _final_url = await safe_http_get_json(
            rdap_url,
            headers={"Accept": "application/rdap+json, application/json"},
            transport=transport,
            ssrf_resolver=ssrf_resolver,
            execution_mode=ExecutionMode.LIVE,
        )
        if not isinstance(payload, dict):
            raise ValueError("Unexpected non-object RDAP payload")
        return build_envelope(
            tool_name=tool_name,
            data=_parse_rdap_payload(payload),
            provider_mode=ProviderMode.LIVE,
            tainted=True,
            started_at=started,
            warnings=warnings,
        )
    except SSRFBlockedError as exc:
        return error_envelope(
            tool_name=tool_name,
            error_code=exc.error_code,
            message=str(exc),
            provider_mode=ProviderMode.LIVE,
            started_at=started,
            tainted=True,
        )
    except (SafeHTTPStatusError, ValueError, RuntimeError) as exc:
        warnings.append(f"RDAP lookup failed ({exc}); attempting python-whois fallback" if not is_ip else f"RDAP lookup failed: {exc}")

    if not is_ip:
        fallback_fn = whois_fallback or _default_whois_lookup
        try:
            fallback_data = await asyncio.to_thread(fallback_fn, normalized_target)
            return build_envelope(
                tool_name=tool_name,
                data=fallback_data,
                provider_mode=ProviderMode.LIVE,
                tainted=True,
                started_at=started,
                warnings=warnings,
            )
        except Exception as exc:
            warnings.append(f"python-whois fallback failed: {exc}")

    return error_envelope(
        tool_name=tool_name,
        error_code="RDAP_LOOKUP_FAILED",
        message=f"Unable to retrieve RDAP/WHOIS record for {normalized_target}",
        provider_mode=ProviderMode.LIVE,
        started_at=started,
        tainted=True,
        warnings=warnings,
    )


def _detect_cdn_provider(records: dict[str, list[str]]) -> str | None:
    haystack_parts: list[str] = []
    for rtype in ("CNAME", "NS", "SOA", "TXT"):
        haystack_parts.extend(records.get(rtype, []))
    haystack = " ".join(haystack_parts).lower()
    for needle, label in _CDN_PATTERNS:
        if needle in haystack:
            return label
    return None


async def _default_dns_query(domain: str, rtype: str) -> list[str]:
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = 2.0
    resolver.lifetime = 3.0
    try:
        answer = await resolver.resolve(domain, rtype)
        return [rdata.to_text().strip('"') for rdata in answer]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.YXDOMAIN):
        return []


async def dns_and_subdomain_enum(
    domain: str,
    include_crtsh: bool = True,
    max_subdomains: int = 50,
    execution_mode: str = "demo",
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    ssrf_resolver: DnsResolver | None = None,
    dns_query_fn: DnsQueryFn | None = None,
) -> ToolEnvelope:
    """Resolve DNS records (dnspython) and enumerate subdomains via Certificate Transparency (crt.sh)."""
    started = time.monotonic()
    tool_name = "osint_dns_and_subdomain_enum"
    mode = parse_execution_mode(execution_mode)
    if mode is None:
        return error_envelope(
            tool_name=tool_name,
            error_code="INVALID_EXECUTION_MODE",
            message=f"Unsupported execution_mode: {execution_mode}",
            provider_mode=ProviderMode.UNCONFIGURED,
            started_at=started,
            tainted=True,
        )

    validated = validate_ioc(IOCType.DOMAIN, domain, execution_mode=mode)
    if validated is None:
        return error_envelope(
            tool_name=tool_name,
            error_code="INVALID_DOMAIN",
            message=f"Invalid domain for {mode.value} mode: {domain}",
            provider_mode=ProviderMode.DEMO_FIXTURE if mode == ExecutionMode.DEMO else ProviderMode.LIVE,
            started_at=started,
            tainted=True,
        )
    norm_domain = validated.normalized_value
    sub_cap = max(0, min(int(max_subdomains), 500))

    if mode == ExecutionMode.DEMO:
        dataset = load_demo_dataset()
        dns_map = dataset.get("dns_records", {})
        if isinstance(dns_map, dict) and norm_domain in dns_map:
            entry = dict(dns_map[norm_domain])
            subdomains = list(entry.get("crtsh_subdomains", []))[:sub_cap] if include_crtsh else []
            entry["crtsh_subdomains"] = subdomains
            return build_envelope(
                tool_name=tool_name,
                data=entry,
                provider_mode=ProviderMode.DEMO_FIXTURE,
                tainted=True,
                started_at=started,
            )
        mock_subdomains = [f"api.{norm_domain}", f"portal.{norm_domain}"][:sub_cap] if include_crtsh else []
        mock_data = {
            "records": {
                "A": ["203.0.113.42"],
                "AAAA": [],
                "MX": [],
                "NS": ["ns1.demodns.invalid", "ns2.demodns.invalid"],
                "TXT": ["v=spf1 -all"],
                "CNAME": [],
                "SOA": ["ns1.demodns.invalid"],
            },
            "cdn_provider_detected": None,
            "crtsh_subdomains": mock_subdomains,
            "cert_issuers_history": ["Let's Encrypt Demo CA"] if include_crtsh else [],
        }
        return build_envelope(
            tool_name=tool_name,
            data=mock_data,
            provider_mode=ProviderMode.MOCK,
            tainted=True,
            started_at=started,
            warnings=[
                f"Domain '{norm_domain}' not found in syndicate_demo_dataset.json dns_records; returned synthetic MOCK record"
            ],
        )

    # Live mode: dnspython record queries in parallel + optional crt.sh CT log lookup.
    query_fn = dns_query_fn or _default_dns_query
    records: dict[str, list[str]] = {rtype: [] for rtype in _DNS_RECORD_TYPES}
    warnings: list[str] = []
    dns_errors = 0
    results = await asyncio.gather(
        *(query_fn(norm_domain, rtype) for rtype in _DNS_RECORD_TYPES),
        return_exceptions=True,
    )
    for rtype, res in zip(_DNS_RECORD_TYPES, results, strict=True):
        if isinstance(res, (dns.exception.DNSException, OSError, TimeoutError)):
            dns_errors += 1
            warnings.append(f"DNS {rtype} query failed for {norm_domain}: {res}")
        elif isinstance(res, BaseException):
            raise res
        else:
            records[rtype] = [str(v) for v in res]

    crtsh_subdomains: list[str] = []
    cert_issuers: list[str] = []
    if include_crtsh and sub_cap > 0:
        crtsh_url = f"https://crt.sh/?q=%25.{quote(norm_domain, safe='')}&output=json"
        try:
            payload, _headers, _final_url = await safe_http_get_json(
                crtsh_url,
                headers={"Accept": "application/json"},
                transport=transport,
                ssrf_resolver=ssrf_resolver,
                execution_mode=ExecutionMode.LIVE,
            )
            if isinstance(payload, list):
                seen_subs: set[str] = set()
                seen_issuers: set[str] = set()
                suffix = f".{norm_domain}"
                for row in payload:
                    if not isinstance(row, dict):
                        continue
                    issuer = row.get("issuer_name")
                    if isinstance(issuer, str) and issuer.strip() and issuer.strip() not in seen_issuers:
                        seen_issuers.add(issuer.strip())
                        if len(cert_issuers) < 20:
                            cert_issuers.append(issuer.strip())
                    name_val = row.get("name_value")
                    if not isinstance(name_val, str):
                        continue
                    for line in name_val.splitlines():
                        candidate = line.strip().lower().rstrip(".")
                        if candidate.startswith("*."):
                            candidate = candidate[2:]
                        if (
                            candidate
                            and (candidate == norm_domain or candidate.endswith(suffix))
                            and candidate not in seen_subs
                        ):
                            seen_subs.add(candidate)
                            crtsh_subdomains.append(candidate)
                            if len(crtsh_subdomains) >= sub_cap:
                                break
                    if len(crtsh_subdomains) >= sub_cap:
                        break
            else:
                warnings.append("crt.sh returned unexpected non-list JSON payload")
        except SSRFBlockedError as exc:
            warnings.append(f"crt.sh request blocked: {exc}")
        except (SafeHTTPStatusError, ValueError, RuntimeError) as exc:
            warnings.append(f"crt.sh lookup failed: {exc}")

    return build_envelope(
        tool_name=tool_name,
        data={
            "records": records,
            "cdn_provider_detected": _detect_cdn_provider(records),
            "crtsh_subdomains": crtsh_subdomains[:sub_cap],
            "cert_issuers_history": cert_issuers,
        },
        provider_mode=ProviderMode.LIVE,
        tainted=True,
        started_at=started,
        warnings=warnings,
    )


def _cymru_query_name(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    if isinstance(ip_obj, ipaddress.IPv4Address):
        reversed_octets = ".".join(reversed(str(ip_obj).split(".")))
        return f"{reversed_octets}.origin.asn.cymru.com"
    nibbles = ip_obj.exploded.replace(":", "")[::-1]
    return f"{'.'.join(nibbles)}.origin6.asn.cymru.com"


def _is_cloud_org(text: str | None) -> bool:
    if not text:
        return False
    lower = text.lower()
    return any(kw in lower for kw in _CLOUD_ORG_KEYWORDS)


def _is_bulletproof_org(text: str | None) -> bool:
    if not text:
        return False
    lower = text.lower()
    return any(kw in lower for kw in _BULLETPROOF_RISK_KEYWORDS)


def _default_mmdb_lookup(ip_str: str, mmdb_path: Path) -> dict[str, Any]:
    import geoip2.database

    with geoip2.database.Reader(str(mmdb_path)) as reader:
        try:
            resp = reader.city(ip_str)
            return {
                "country_code": resp.country.iso_code,
                "region": resp.subdivisions.most_specific.iso_code or resp.subdivisions.most_specific.name,
                "city": resp.city.name,
            }
        except Exception:
            asn_resp = reader.asn(ip_str)
            return {
                "asn": f"AS{asn_resp.autonomous_system_number}" if asn_resp.autonomous_system_number else None,
                "as_org": asn_resp.autonomous_system_organization,
            }


async def ip_geo_asn_lookup(
    ip: str,
    execution_mode: str = "demo",
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    ssrf_resolver: DnsResolver | None = None,
    cymru_txt_fn: DnsQueryFn | None = None,
    mmdb_path: str | None = None,
    mmdb_reader_fn: MmdbLookupFn | None = None,
) -> ToolEnvelope:
    """Resolve IP geolocation and ASN metadata using MMDB, Team Cymru DNS TXT, and ip-api.com."""
    started = time.monotonic()
    tool_name = "osint_ip_geo_asn_lookup"
    mode = parse_execution_mode(execution_mode)
    if mode is None:
        return error_envelope(
            tool_name=tool_name,
            error_code="INVALID_EXECUTION_MODE",
            message=f"Unsupported execution_mode: {execution_mode}",
            provider_mode=ProviderMode.UNCONFIGURED,
            started_at=started,
            tainted=True,
        )

    raw_ip = (ip or "").strip()
    try:
        ip_obj = ipaddress.ip_address(raw_ip)
    except ValueError:
        return error_envelope(
            tool_name=tool_name,
            error_code="INVALID_IP",
            message=f"Invalid IP address: {raw_ip}",
            provider_mode=ProviderMode.DEMO_FIXTURE if mode == ExecutionMode.DEMO else ProviderMode.LIVE,
            started_at=started,
            tainted=True,
        )
    canonical_ip = str(ip_obj)

    if mode == ExecutionMode.DEMO:
        dataset = load_demo_dataset()
        geo_map = dataset.get("ip_geo_asn", {})
        if isinstance(geo_map, dict) and canonical_ip in geo_map:
            return build_envelope(
                tool_name=tool_name,
                data=dict(geo_map[canonical_ip]),
                provider_mode=ProviderMode.DEMO_FIXTURE,
                tainted=True,
                started_at=started,
            )
        mock_data = {
            "ip": canonical_ip,
            "asn": "AS64496",
            "as_org": "DEMO-MOCK-NET (Synthetic Fallback)",
            "isp": "Demo Mock ISP",
            "country_code": "XX",
            "region": None,
            "city": None,
            "is_cloud_or_cdn": False,
            "is_bulletproof_risk_tag": False,
            "abuse_contact": None,
        }
        return build_envelope(
            tool_name=tool_name,
            data=mock_data,
            provider_mode=ProviderMode.MOCK,
            tainted=True,
            started_at=started,
            warnings=[
                f"IP '{canonical_ip}' not found in syndicate_demo_dataset.json ip_geo_asn; returned synthetic MOCK record"
            ],
        )

    # Live mode: optional local GeoLite2 MMDB -> Team Cymru DNS TXT -> ip-api.com fallback.
    result: dict[str, Any] = {
        "ip": canonical_ip,
        "asn": None,
        "as_org": None,
        "isp": None,
        "country_code": None,
        "region": None,
        "city": None,
        "is_cloud_or_cdn": False,
        "is_bulletproof_risk_tag": False,
        "abuse_contact": None,
    }
    warnings: list[str] = []
    any_source_ok = False

    configured_mmdb = (mmdb_path if mmdb_path is not None else os.getenv("GEOIP_MMDB_PATH", "")).strip()
    if configured_mmdb:
        db_file = Path(configured_mmdb)
        if db_file.is_file():
            reader_fn = mmdb_reader_fn or _default_mmdb_lookup
            try:
                mmdb_info = await asyncio.to_thread(reader_fn, canonical_ip, db_file)
                for key in ("asn", "as_org", "isp", "country_code", "region", "city"):
                    if mmdb_info.get(key):
                        result[key] = mmdb_info[key]
                any_source_ok = True
            except Exception as exc:
                warnings.append(f"GeoIP MMDB lookup failed: {exc}")
        else:
            warnings.append(f"Configured GEOIP_MMDB_PATH does not exist: {configured_mmdb}")

    txt_fn = cymru_txt_fn or _default_dns_query
    cymru_name = _cymru_query_name(ip_obj)
    try:
        txt_records = await txt_fn(cymru_name, "TXT")
        if txt_records:
            parts = [p.strip() for p in txt_records[0].split("|")]
            if parts and parts[0].isdigit():
                asn_num = parts[0]
                result["asn"] = f"AS{asn_num}"
                any_source_ok = True
                if len(parts) >= 3 and parts[2]:
                    result["country_code"] = result["country_code"] or parts[2].upper()
                try:
                    org_txt = await txt_fn(f"AS{asn_num}.asn.cymru.com", "TXT")
                    if org_txt:
                        org_parts = [p.strip() for p in org_txt[0].split("|")]
                        if len(org_parts) >= 5 and org_parts[4]:
                            result["as_org"] = result["as_org"] or org_parts[4]
                except (dns.exception.DNSException, OSError, TimeoutError) as exc:
                    warnings.append(f"Team Cymru ASN description lookup failed: {exc}")
    except (dns.exception.DNSException, OSError, TimeoutError) as exc:
        warnings.append(f"Team Cymru DNS lookup failed: {exc}")

    needs_http_fallback = not any_source_ok or result["city"] is None or result["as_org"] is None
    if needs_http_fallback:
        fallback_url = (
            f"http://ip-api.com/json/{quote(canonical_ip, safe='')}"
            "?fields=status,message,countryCode,regionName,city,isp,org,as,hosting"
        )
        try:
            payload, _headers, _final_url = await safe_http_get_json(
                fallback_url,
                timeout_s=6.0,
                transport=transport,
                ssrf_resolver=ssrf_resolver,
                execution_mode=ExecutionMode.LIVE,
            )
            if isinstance(payload, dict) and payload.get("status") == "success":
                any_source_ok = True
                as_field = str(payload.get("as", "")).strip()
                if not result["asn"] and as_field.upper().startswith("AS"):
                    result["asn"] = as_field.split(" ", 1)[0]
                if not result["as_org"]:
                    result["as_org"] = payload.get("org") or (
                        as_field.split(" ", 1)[1] if " " in as_field else None
                    )
                result["isp"] = result["isp"] or payload.get("isp")
                result["country_code"] = result["country_code"] or payload.get("countryCode")
                result["region"] = result["region"] or payload.get("regionName")
                result["city"] = result["city"] or payload.get("city")
                if payload.get("hosting") is True:
                    result["is_cloud_or_cdn"] = True
            elif isinstance(payload, dict):
                warnings.append(f"ip-api.com returned status={payload.get('status')}: {payload.get('message')}")
        except SSRFBlockedError as exc:
            warnings.append(f"ip-api.com fallback blocked: {exc}")
        except (SafeHTTPStatusError, ValueError, RuntimeError) as exc:
            warnings.append(f"ip-api.com fallback failed: {exc}")

    if not any_source_ok:
        return error_envelope(
            tool_name=tool_name,
            error_code="IP_GEO_LOOKUP_FAILED",
            message=f"All IP Geo/ASN sources failed for {canonical_ip}",
            provider_mode=ProviderMode.LIVE,
            started_at=started,
            tainted=True,
            warnings=warnings,
        )

    org_text = " ".join(str(x) for x in (result.get("as_org"), result.get("isp")) if x)
    if _is_cloud_org(org_text):
        result["is_cloud_or_cdn"] = True
    if _is_bulletproof_org(org_text):
        result["is_bulletproof_risk_tag"] = True

    return build_envelope(
        tool_name=tool_name,
        data=result,
        provider_mode=ProviderMode.LIVE,
        tainted=True,
        started_at=started,
        warnings=warnings,
    )
