"""URLScan, VirusTotal v3, AbuseIPDB v2, and pluggable Code Leak search OSINT tools."""

from __future__ import annotations

import base64
import datetime as dt
import ipaddress
import os
import re
import time
from dataclasses import dataclass, field
from typing import Any, Protocol
from urllib.parse import quote

import httpx

from adhiksha.schemas.enums import ExecutionMode, IOCType, ProviderMode
from adhiksha.security.ioc_validator import validate_ioc
from adhiksha.security.secret_redactor import redact_secrets
from adhiksha.security.ssrf_guard import DnsResolver, SSRFBlockedError
from mcp_servers.common.envelope import (
    ToolEnvelope,
    build_envelope,
    error_envelope,
    load_demo_dataset,
)
from mcp_servers.mcp_osint_free.domain_ip_tools import (
    SafeHTTPStatusError,
    parse_execution_mode,
    safe_http_get_json,
    scrub_exact,
)

_HASH_RE = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")


@dataclass(frozen=True)
class CodeLeakSearchResult:
    """Normalized result returned by pluggable CodeLeakProvider implementations."""

    hits: list[dict[str, Any]]
    provider_mode: ProviderMode
    warnings: list[str] = field(default_factory=list)
    error: str | None = None
    error_code: str | None = None


class CodeLeakProvider(Protocol):
    """Protocol for pluggable code/paste leak search backends."""

    provider_name: str

    async def search(
        self,
        query: str,
        *,
        max_results: int,
        execution_mode: ExecutionMode,
        transport: httpx.AsyncBaseTransport | None = None,
        ssrf_resolver: DnsResolver | None = None,
    ) -> CodeLeakSearchResult: ...


class GitHubCodeLeakProvider:
    """GitHub REST API v3 code search provider (optional GITHUB_TOKEN Bearer auth)."""

    provider_name = "github"

    def __init__(self, github_token: str | None = None) -> None:
        self._explicit_token = github_token

    async def search(
        self,
        query: str,
        *,
        max_results: int,
        execution_mode: ExecutionMode,
        transport: httpx.AsyncBaseTransport | None = None,
        ssrf_resolver: DnsResolver | None = None,
    ) -> CodeLeakSearchResult:
        token = (
            self._explicit_token
            if self._explicit_token is not None
            else os.getenv("GITHUB_TOKEN", "")
        ).strip()
        headers = {
            "Accept": "application/vnd.github.text-match+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "ADHIKSHA-OSINT/0.1",
        }
        scrub_vals: tuple[str, ...] = ()
        if token:
            headers["Authorization"] = f"Bearer {token}"
            scrub_vals = (token,)

        try:
            payload, _resp_headers, _final_url = await safe_http_get_json(
                "https://api.github.com/search/code",
                headers=headers,
                params={"q": query, "per_page": max_results},
                transport=transport,
                ssrf_resolver=ssrf_resolver,
                execution_mode=execution_mode,
                scrub_values=scrub_vals,
            )
        except SSRFBlockedError as exc:
            return CodeLeakSearchResult(
                hits=[],
                provider_mode=ProviderMode.LIVE,
                error=scrub_exact(str(exc), scrub_vals),
                error_code=exc.error_code,
            )
        except SafeHTTPStatusError as exc:
            if exc.status_code in {403, 429} and not token:
                return CodeLeakSearchResult(
                    hits=[],
                    provider_mode=ProviderMode.UNCONFIGURED,
                    warnings=["GitHub code search rate-limited/restricted without GITHUB_TOKEN"],
                    error="GitHub code search requires GITHUB_TOKEN or hit unauthenticated rate limit",
                    error_code="GITHUB_RATE_LIMITED_UNAUTHENTICATED",
                )
            if exc.status_code == 401:
                return CodeLeakSearchResult(
                    hits=[],
                    provider_mode=ProviderMode.LIVE,
                    error=scrub_exact("GitHub API authentication failed (401)", scrub_vals),
                    error_code="GITHUB_AUTH_FAILED",
                )
            if exc.status_code in {403, 429}:
                return CodeLeakSearchResult(
                    hits=[],
                    provider_mode=ProviderMode.LIVE,
                    error=scrub_exact(f"GitHub API rate limit exceeded ({exc.status_code})", scrub_vals),
                    error_code="RATE_LIMITED",
                )
            return CodeLeakSearchResult(
                hits=[],
                provider_mode=ProviderMode.LIVE,
                error=scrub_exact(str(exc), scrub_vals),
                error_code="CODE_LEAK_SEARCH_FAILED",
            )
        except (ValueError, RuntimeError) as exc:
            return CodeLeakSearchResult(
                hits=[],
                provider_mode=ProviderMode.LIVE,
                error=scrub_exact(str(exc), scrub_vals),
                error_code="CODE_LEAK_SEARCH_FAILED",
            )

        items = payload.get("items", []) if isinstance(payload, dict) else []
        hits: list[dict[str, Any]] = []
        for item in items[:max_results]:
            if not isinstance(item, dict):
                continue
            raw_repo = item.get("repository")
            repo = raw_repo if isinstance(raw_repo, dict) else {}
            raw_owner = repo.get("owner")
            owner = raw_owner if isinstance(raw_owner, dict) else {}
            repo_full = str(repo.get("full_name", "unknown/repo"))
            file_path = str(item.get("path", "")).strip()
            repo_or_paste_id = f"{repo_full}:{file_path}" if file_path else repo_full

            fragments: list[str] = []
            text_matches = item.get("text_matches")
            if isinstance(text_matches, list):
                for tm in text_matches:
                    if isinstance(tm, dict) and isinstance(tm.get("fragment"), str):
                        fragments.append(tm["fragment"].strip())
            raw_excerpt = " | ".join(fragments) if fragments else str(item.get("name", ""))
            redacted_excerpt, _ = redact_secrets(raw_excerpt)
            redacted_excerpt = scrub_exact(redacted_excerpt[:500], scrub_vals)

            hits.append(
                {
                    "platform": "github",
                    "repo_or_paste_id": repo_or_paste_id,
                    "url": str(item.get("html_url", "")),
                    "author_alias": str(owner.get("login", "unknown")),
                    "matched_excerpt_redacted": redacted_excerpt,
                    "timestamp": str(repo.get("updated_at") or ""),
                }
            )

        return CodeLeakSearchResult(hits=hits, provider_mode=ProviderMode.LIVE)


async def urlscan_search(
    query: str,
    max_results: int = 10,
    execution_mode: str = "demo",
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    ssrf_resolver: DnsResolver | None = None,
    api_key: str | None = None,
) -> ToolEnvelope:
    """Search URLScan.io public scan archive (synthetic MOCK fallback in demo mode)."""
    started = time.monotonic()
    tool_name = "osint_urlscan_search"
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

    cleaned_query = (query or "").strip()
    if not cleaned_query:
        return error_envelope(
            tool_name=tool_name,
            error_code="INVALID_QUERY",
            message="URLScan query must not be empty",
            provider_mode=ProviderMode.MOCK if mode == ExecutionMode.DEMO else ProviderMode.LIVE,
            started_at=started,
            tainted=True,
        )
    limit = max(1, min(int(max_results), 100))

    if mode == ExecutionMode.DEMO:
        dataset = load_demo_dataset()
        urlscan_map = dataset.get("urlscan")
        q_lower = cleaned_query.lower()
        if isinstance(urlscan_map, dict) and cleaned_query in urlscan_map:
            return build_envelope(
                tool_name=tool_name,
                data={"matches": list(urlscan_map[cleaned_query])[:limit]},
                provider_mode=ProviderMode.DEMO_FIXTURE,
                tainted=True,
                started_at=started,
            )

        matches: list[dict[str, Any]] = []
        if "echallan-demo.invalid" in q_lower:
            matches.append(
                {
                    "scan_id": "mock-urlscan-echallan-001",
                    "page_url": "https://echallan-demo.invalid/echallan-pay",
                    "ip": "203.0.113.42",
                    "asn": "AS64496",
                    "screenshot_url": None,
                    "date": "2026-12-27T09:15:00Z",
                    "domain": "echallan-demo.invalid",
                }
            )
        if "kseb-kyc-demo.invalid" in q_lower:
            matches.append(
                {
                    "scan_id": "mock-urlscan-kseb-001",
                    "page_url": "https://kseb-kyc-demo.invalid/kseb-kyc",
                    "ip": "203.0.113.42",
                    "asn": "AS64496",
                    "screenshot_url": None,
                    "date": "2026-12-26T18:30:00Z",
                    "domain": "kseb-kyc-demo.invalid",
                }
            )
        return build_envelope(
            tool_name=tool_name,
            data={"matches": matches[:limit]},
            provider_mode=ProviderMode.MOCK,
            tainted=True,
            started_at=started,
            warnings=["urlscan section absent in syndicate_demo_dataset.json; returned synthetic MOCK response"],
        )

    key = (api_key if api_key is not None else os.getenv("URLSCAN_API_KEY", "")).strip()
    headers = {"Accept": "application/json"}
    scrub_vals: tuple[str, ...] = ()
    if key:
        headers["API-Key"] = key
        scrub_vals = (key,)

    try:
        payload, _resp_headers, _final_url = await safe_http_get_json(
            "https://urlscan.io/api/v1/search/",
            headers=headers,
            params={"q": cleaned_query, "size": limit},
            transport=transport,
            ssrf_resolver=ssrf_resolver,
            execution_mode=ExecutionMode.LIVE,
            scrub_values=scrub_vals,
        )
    except SSRFBlockedError as exc:
        return error_envelope(
            tool_name=tool_name,
            error_code=exc.error_code,
            message=scrub_exact(str(exc), scrub_vals),
            provider_mode=ProviderMode.LIVE,
            started_at=started,
            tainted=True,
        )
    except SafeHTTPStatusError as exc:
        code = "URLSCAN_RATE_LIMITED" if exc.status_code == 429 else "URLSCAN_SEARCH_FAILED"
        return error_envelope(
            tool_name=tool_name,
            error_code=code,
            message=scrub_exact(str(exc), scrub_vals),
            provider_mode=ProviderMode.LIVE,
            started_at=started,
            tainted=True,
        )
    except (ValueError, RuntimeError) as exc:
        return error_envelope(
            tool_name=tool_name,
            error_code="URLSCAN_SEARCH_FAILED",
            message=scrub_exact(str(exc), scrub_vals),
            provider_mode=ProviderMode.LIVE,
            started_at=started,
            tainted=True,
        )

    raw_results = payload.get("results", []) if isinstance(payload, dict) else []
    parsed_matches: list[dict[str, Any]] = []
    for row in raw_results[:limit]:
        if not isinstance(row, dict):
            continue
        raw_page = row.get("page")
        page = raw_page if isinstance(raw_page, dict) else {}
        raw_task = row.get("task")
        task = raw_task if isinstance(raw_task, dict) else {}
        parsed_matches.append(
            {
                "scan_id": str(row.get("_id", "")),
                "page_url": page.get("url"),
                "ip": page.get("ip"),
                "asn": page.get("asn"),
                "screenshot_url": row.get("screenshot"),
                "date": task.get("time"),
                "domain": page.get("domain"),
            }
        )

    return build_envelope(
        tool_name=tool_name,
        data={"matches": parsed_matches},
        provider_mode=ProviderMode.LIVE,
        tainted=True,
        started_at=started,
    )


def _vt_epoch_to_iso(value: Any) -> str | None:
    if isinstance(value, (int, float)):
        return dt.datetime.fromtimestamp(value, tz=dt.UTC).isoformat().replace("+00:00", "Z")
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


async def virustotal_lookup(
    ioc_type: str,
    value: str,
    execution_mode: str = "demo",
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    ssrf_resolver: DnsResolver | None = None,
    api_key: str | None = None,
) -> ToolEnvelope:
    """Query VirusTotal API v3 (fail-closed UNCONFIGURED in live mode if VT_API_KEY is absent)."""
    started = time.monotonic()
    tool_name = "osint_virustotal_lookup"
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

    kind = (ioc_type or "").strip().lower()
    raw_value = (value or "").strip()
    if kind not in {"ip", "domain", "url", "hash", "file", "sha256", "md5", "sha1", "apk_sha256"}:
        return error_envelope(
            tool_name=tool_name,
            error_code="INVALID_IOC_TYPE",
            message=f"Unsupported VirusTotal ioc_type: {kind}",
            provider_mode=ProviderMode.MOCK if mode == ExecutionMode.DEMO else ProviderMode.LIVE,
            started_at=started,
            tainted=True,
        )
    if not raw_value:
        return error_envelope(
            tool_name=tool_name,
            error_code="INVALID_IOC",
            message="VirusTotal lookup value must not be empty",
            provider_mode=ProviderMode.MOCK if mode == ExecutionMode.DEMO else ProviderMode.LIVE,
            started_at=started,
            tainted=True,
        )

    if mode == ExecutionMode.DEMO:
        dataset = load_demo_dataset()
        vt_map = dataset.get("virustotal")
        if isinstance(vt_map, dict) and raw_value in vt_map:
            return build_envelope(
                tool_name=tool_name,
                data=dict(vt_map[raw_value]),
                provider_mode=ProviderMode.DEMO_FIXTURE,
                tainted=True,
                started_at=started,
            )
        return build_envelope(
            tool_name=tool_name,
            data={
                "malicious_count": 0,
                "suspicious_count": 0,
                "harmless_count": 0,
                "reputation": 0,
                "last_analysis_date": None,
                "tags": ["synthetic_mock"],
                "linked_relations": [],
            },
            provider_mode=ProviderMode.MOCK,
            tainted=True,
            started_at=started,
            warnings=["virustotal section absent in syndicate_demo_dataset.json; returned synthetic MOCK schema response"],
        )

    key = (api_key if api_key is not None else os.getenv("VT_API_KEY", "")).strip()
    if not key:
        return error_envelope(
            tool_name=tool_name,
            error_code="API_KEY_UNCONFIGURED",
            message="VT_API_KEY is not configured; live VirusTotal lookup skipped",
            provider_mode=ProviderMode.UNCONFIGURED,
            started_at=started,
            tainted=True,
        )

    if kind == "ip":
        try:
            canonical_val = str(ipaddress.ip_address(raw_value))
        except ValueError:
            return error_envelope(
                tool_name=tool_name,
                error_code="INVALID_IOC",
                message=f"Invalid IP address for VirusTotal lookup: {raw_value}",
                provider_mode=ProviderMode.LIVE,
                started_at=started,
                tainted=True,
            )
        endpoint = f"https://www.virustotal.com/api/v3/ip_addresses/{quote(canonical_val, safe='')}"
    elif kind == "domain":
        validated = validate_ioc(IOCType.DOMAIN, raw_value, execution_mode=ExecutionMode.LIVE)
        if validated is None:
            return error_envelope(
                tool_name=tool_name,
                error_code="INVALID_IOC",
                message=f"Invalid domain for VirusTotal lookup: {raw_value}",
                provider_mode=ProviderMode.LIVE,
                started_at=started,
                tainted=True,
            )
        endpoint = f"https://www.virustotal.com/api/v3/domains/{quote(validated.normalized_value, safe='')}"
    elif kind == "url":
        validated = validate_ioc(IOCType.URL, raw_value, execution_mode=ExecutionMode.LIVE)
        if validated is None:
            return error_envelope(
                tool_name=tool_name,
                error_code="INVALID_IOC",
                message=f"Invalid URL for VirusTotal lookup: {raw_value}",
                provider_mode=ProviderMode.LIVE,
                started_at=started,
                tainted=True,
            )
        url_id = base64.urlsafe_b64encode(validated.normalized_value.encode("utf-8")).decode("ascii").rstrip("=")
        endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    else:
        if not _HASH_RE.fullmatch(raw_value):
            return error_envelope(
                tool_name=tool_name,
                error_code="INVALID_IOC",
                message=f"Invalid file hash for VirusTotal lookup: {raw_value}",
                provider_mode=ProviderMode.LIVE,
                started_at=started,
                tainted=True,
            )
        endpoint = f"https://www.virustotal.com/api/v3/files/{raw_value.lower()}"

    scrub_vals = (key,)
    try:
        payload, _resp_headers, _final_url = await safe_http_get_json(
            endpoint,
            headers={"x-apikey": key, "Accept": "application/json"},
            transport=transport,
            ssrf_resolver=ssrf_resolver,
            execution_mode=ExecutionMode.LIVE,
            scrub_values=scrub_vals,
        )
    except SSRFBlockedError as exc:
        return error_envelope(
            tool_name=tool_name,
            error_code=exc.error_code,
            message=scrub_exact(str(exc), scrub_vals),
            provider_mode=ProviderMode.LIVE,
            started_at=started,
            tainted=True,
        )
    except SafeHTTPStatusError as exc:
        if exc.status_code == 404:
            return build_envelope(
                tool_name=tool_name,
                data={
                    "malicious_count": 0,
                    "suspicious_count": 0,
                    "harmless_count": 0,
                    "reputation": 0,
                    "last_analysis_date": None,
                    "tags": [],
                    "linked_relations": [],
                },
                provider_mode=ProviderMode.LIVE,
                tainted=True,
                started_at=started,
                warnings=["IOC not found in VirusTotal database (HTTP 404)"],
            )
        if exc.status_code in {401, 403}:
            code = "VT_AUTH_FAILED"
        elif exc.status_code == 429:
            code = "VT_RATE_LIMITED"
        else:
            code = "VT_LOOKUP_FAILED"
        return error_envelope(
            tool_name=tool_name,
            error_code=code,
            message=scrub_exact(str(exc), scrub_vals),
            provider_mode=ProviderMode.LIVE,
            started_at=started,
            tainted=True,
        )
    except (ValueError, RuntimeError) as exc:
        return error_envelope(
            tool_name=tool_name,
            error_code="VT_LOOKUP_FAILED",
            message=scrub_exact(str(exc), scrub_vals),
            provider_mode=ProviderMode.LIVE,
            started_at=started,
            tainted=True,
        )

    attrs = (
        payload.get("data", {}).get("attributes", {})
        if isinstance(payload, dict) and isinstance(payload.get("data"), dict)
        else {}
    )
    raw_stats = attrs.get("last_analysis_stats")
    stats = raw_stats if isinstance(raw_stats, dict) else {}
    relationships = (
        payload.get("data", {}).get("relationships", {})
        if isinstance(payload, dict) and isinstance(payload.get("data"), dict)
        else {}
    )
    linked_relations: list[dict[str, Any]] = []
    if isinstance(relationships, dict):
        for rel_name, rel_obj in relationships.items():
            if not isinstance(rel_obj, dict):
                continue
            rel_data = rel_obj.get("data")
            if isinstance(rel_data, list):
                for entry in rel_data[:10]:
                    if isinstance(entry, dict):
                        linked_relations.append(
                            {
                                "relation": rel_name,
                                "type": entry.get("type"),
                                "id": entry.get("id"),
                            }
                        )

    return build_envelope(
        tool_name=tool_name,
        data={
            "malicious_count": int(stats.get("malicious", 0)),
            "suspicious_count": int(stats.get("suspicious", 0)),
            "harmless_count": int(stats.get("harmless", 0)),
            "reputation": int(attrs.get("reputation", 0)),
            "last_analysis_date": _vt_epoch_to_iso(attrs.get("last_analysis_date")),
            "tags": [str(t) for t in attrs.get("tags", []) if isinstance(t, str)],
            "linked_relations": linked_relations,
        },
        provider_mode=ProviderMode.LIVE,
        tainted=True,
        started_at=started,
    )


async def abuseipdb_check(
    ip: str,
    max_age_days: int = 90,
    execution_mode: str = "demo",
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    ssrf_resolver: DnsResolver | None = None,
    api_key: str | None = None,
) -> ToolEnvelope:
    """Query AbuseIPDB API v2 (fail-closed UNCONFIGURED in live mode if ABUSEIPDB_API_KEY is absent)."""
    started = time.monotonic()
    tool_name = "osint_abuseipdb_check"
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

    try:
        canonical_ip = str(ipaddress.ip_address((ip or "").strip()))
    except ValueError:
        return error_envelope(
            tool_name=tool_name,
            error_code="INVALID_IP",
            message=f"Invalid IP address: {ip}",
            provider_mode=ProviderMode.MOCK if mode == ExecutionMode.DEMO else ProviderMode.LIVE,
            started_at=started,
            tainted=True,
        )
    age_days = max(1, min(int(max_age_days), 365))

    if mode == ExecutionMode.DEMO:
        dataset = load_demo_dataset()
        abuse_map = dataset.get("abuseipdb")
        if isinstance(abuse_map, dict) and canonical_ip in abuse_map:
            return build_envelope(
                tool_name=tool_name,
                data=dict(abuse_map[canonical_ip]),
                provider_mode=ProviderMode.DEMO_FIXTURE,
                tainted=True,
                started_at=started,
            )
        return build_envelope(
            tool_name=tool_name,
            data={
                "abuse_confidence_score": 0,
                "total_reports": 0,
                "distinct_users": 0,
                "usage_type": "Data Center/Web Hosting/Transit (Mock)",
                "domain": "demohost.invalid",
                "last_reported_at": None,
            },
            provider_mode=ProviderMode.MOCK,
            tainted=True,
            started_at=started,
            warnings=["abuseipdb section absent in syndicate_demo_dataset.json; returned synthetic MOCK schema response"],
        )

    key = (api_key if api_key is not None else os.getenv("ABUSEIPDB_API_KEY", "")).strip()
    if not key:
        return error_envelope(
            tool_name=tool_name,
            error_code="API_KEY_UNCONFIGURED",
            message="ABUSEIPDB_API_KEY is not configured; live AbuseIPDB check skipped",
            provider_mode=ProviderMode.UNCONFIGURED,
            started_at=started,
            tainted=True,
        )

    scrub_vals = (key,)
    try:
        payload, _resp_headers, _final_url = await safe_http_get_json(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": key, "Accept": "application/json"},
            params={"ipAddress": canonical_ip, "maxAgeInDays": age_days},
            transport=transport,
            ssrf_resolver=ssrf_resolver,
            execution_mode=ExecutionMode.LIVE,
            scrub_values=scrub_vals,
        )
    except SSRFBlockedError as exc:
        return error_envelope(
            tool_name=tool_name,
            error_code=exc.error_code,
            message=scrub_exact(str(exc), scrub_vals),
            provider_mode=ProviderMode.LIVE,
            started_at=started,
            tainted=True,
        )
    except SafeHTTPStatusError as exc:
        if exc.status_code in {401, 403}:
            code = "ABUSEIPDB_AUTH_FAILED"
        elif exc.status_code == 429:
            code = "ABUSEIPDB_RATE_LIMITED"
        else:
            code = "ABUSEIPDB_CHECK_FAILED"
        return error_envelope(
            tool_name=tool_name,
            error_code=code,
            message=scrub_exact(str(exc), scrub_vals),
            provider_mode=ProviderMode.LIVE,
            started_at=started,
            tainted=True,
        )
    except (ValueError, RuntimeError) as exc:
        return error_envelope(
            tool_name=tool_name,
            error_code="ABUSEIPDB_CHECK_FAILED",
            message=scrub_exact(str(exc), scrub_vals),
            provider_mode=ProviderMode.LIVE,
            started_at=started,
            tainted=True,
        )

    info = payload.get("data", {}) if isinstance(payload, dict) and isinstance(payload.get("data"), dict) else {}
    return build_envelope(
        tool_name=tool_name,
        data={
            "abuse_confidence_score": int(info.get("abuseConfidenceScore", 0)),
            "total_reports": int(info.get("totalReports", 0)),
            "distinct_users": int(info.get("numDistinctUsers", 0)),
            "usage_type": info.get("usageType"),
            "domain": info.get("domain"),
            "last_reported_at": info.get("lastReportedAt"),
        },
        provider_mode=ProviderMode.LIVE,
        tainted=True,
        started_at=started,
    )


async def code_leak_search(
    query: str,
    max_results: int = 10,
    execution_mode: str = "demo",
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    ssrf_resolver: DnsResolver | None = None,
    provider: CodeLeakProvider | None = None,
    github_token: str | None = None,
) -> ToolEnvelope:
    """Search public code leaks (case-insensitive substring in demo; pluggable CodeLeakProvider in live)."""
    started = time.monotonic()
    tool_name = "osint_code_leak_search"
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

    cleaned_query = (query or "").strip()
    if not cleaned_query:
        return error_envelope(
            tool_name=tool_name,
            error_code="INVALID_QUERY",
            message="Code leak search query must not be empty",
            provider_mode=ProviderMode.DEMO_FIXTURE if mode == ExecutionMode.DEMO else ProviderMode.LIVE,
            started_at=started,
            tainted=True,
        )
    limit = max(1, min(int(max_results), 100))

    if mode == ExecutionMode.DEMO:
        dataset = load_demo_dataset()
        leaks_map = dataset.get("code_leaks", {})
        q_lower = cleaned_query.lower()
        hits: list[dict[str, Any]] = []
        if isinstance(leaks_map, dict):
            for key, entries in leaks_map.items():
                key_lower = str(key).lower()
                key_matched = q_lower in key_lower or key_lower in q_lower
                if not isinstance(entries, list):
                    continue
                for entry in entries:
                    if not isinstance(entry, dict):
                        continue
                    field_haystack = " ".join(
                        str(entry.get(f, ""))
                        for f in (
                            "platform",
                            "repo_or_paste_id",
                            "url",
                            "author_alias",
                            "matched_excerpt_redacted",
                        )
                    ).lower()
                    if key_matched or q_lower in field_haystack:
                        raw_excerpt = str(entry.get("matched_excerpt_redacted", ""))
                        redacted_excerpt, _ = redact_secrets(raw_excerpt)
                        hits.append(
                            {
                                "platform": entry.get("platform"),
                                "repo_or_paste_id": entry.get("repo_or_paste_id"),
                                "url": entry.get("url"),
                                "author_alias": entry.get("author_alias"),
                                "matched_excerpt_redacted": redacted_excerpt,
                                "timestamp": entry.get("timestamp"),
                            }
                        )
                        if len(hits) >= limit:
                            break
                if len(hits) >= limit:
                    break
        return build_envelope(
            tool_name=tool_name,
            data={"hits": hits[:limit]},
            provider_mode=ProviderMode.DEMO_FIXTURE,
            tainted=True,
            started_at=started,
        )

    active_provider: CodeLeakProvider = provider or GitHubCodeLeakProvider(github_token=github_token)
    result = await active_provider.search(
        cleaned_query,
        max_results=limit,
        execution_mode=ExecutionMode.LIVE,
        transport=transport,
        ssrf_resolver=ssrf_resolver,
    )
    if result.error is not None:
        return error_envelope(
            tool_name=tool_name,
            error_code=result.error_code or "CODE_LEAK_SEARCH_FAILED",
            message=result.error,
            provider_mode=result.provider_mode,
            started_at=started,
            tainted=True,
            data={"hits": []},
            warnings=result.warnings,
        )

    return build_envelope(
        tool_name=tool_name,
        data={"hits": result.hits[:limit]},
        provider_mode=result.provider_mode,
        tainted=True,
        started_at=started,
        warnings=result.warnings,
    )
