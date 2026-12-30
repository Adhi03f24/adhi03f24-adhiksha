"""Offline integration tests for mcp-osint-free (demo fixtures + MockTransport live mode)."""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from mcp.shared.memory import create_connected_server_and_client_session
from mcp_servers.common.envelope import ToolEnvelope
from mcp_servers.mcp_osint_free.crypto_tools import crypto_wallet_trace
from mcp_servers.mcp_osint_free.domain_ip_tools import (
    dns_and_subdomain_enum,
    ip_geo_asn_lookup,
    safe_http_get_json,
    whois_rdap_lookup,
)
from mcp_servers.mcp_osint_free.server import create_server, mcp
from mcp_servers.mcp_osint_free.telegram_passive import (
    ALLOWED_TELEGRAM_METHODS,
    _build_telegram_api_url,
    telegram_bot_inspect,
)
from mcp_servers.mcp_osint_free.threat_intel_tools import (
    CodeLeakSearchResult,
    abuseipdb_check,
    code_leak_search,
    urlscan_search,
    virustotal_lookup,
)

from adhiksha.ledger.vault import EvidenceVault
from adhiksha.schemas.enums import ExecutionMode, ProviderMode
from adhiksha.security.secret_redactor import hash_secret
from adhiksha.security.ssrf_guard import SSRFBlockedError

EXPECTED_TOOLS = frozenset(
    {
        "osint_whois_rdap_lookup",
        "osint_dns_and_subdomain_enum",
        "osint_ip_geo_asn_lookup",
        "osint_urlscan_search",
        "osint_virustotal_lookup",
        "osint_abuseipdb_check",
        "osint_code_leak_search",
        "osint_crypto_wallet_trace",
        "osint_telegram_bot_inspect",
    }
)

DEMO_TG_SHA256 = "02a69a312e6912c43f1b1b3d5ae30d67cac6938a4598a3de237c7048c3385b9c"
SYNTH_BOT_TOKEN = "123456789:SYNTHETIC_TEST_TOKEN_ABCDEF_1234"


def _public_resolver(_host: str, _port: int) -> list[str]:
    return ["93.184.216.34"]


def _parse_call_result(res: Any) -> ToolEnvelope:
    assert not res.isError, f"MCP call returned error: {res}"
    if res.structuredContent is not None:
        return ToolEnvelope.model_validate(res.structuredContent)
    assert res.content, "Expected text content in MCP tool result"
    return ToolEnvelope.model_validate(json.loads(res.content[0].text))


async def test_mcp_session_lists_exact_9_tools_and_demo_calls() -> None:
    async with create_connected_server_and_client_session(mcp) as session:
        listed = await session.list_tools()
        names = {tool.name for tool in listed.tools}
        assert names == EXPECTED_TOOLS
        assert len(listed.tools) == 9

        # 1. WHOIS/RDAP demo fixture + MOCK fallback for kseb-kyc-demo.invalid
        rdap_env = _parse_call_result(
            await session.call_tool(
                "osint_whois_rdap_lookup",
                {"target": "echallan-demo.invalid", "execution_mode": "demo"},
            )
        )
        assert rdap_env.tainted is True
        assert rdap_env.provider_mode == ProviderMode.DEMO_FIXTURE
        assert rdap_env.error is None
        assert len(rdap_env.raw_output_sha256) == 64
        for key in (
            "registrar",
            "created_at",
            "updated_at",
            "expires_at",
            "nameservers",
            "status",
            "registrant_country",
            "privacy_protected",
            "abuse_email",
        ):
            assert key in rdap_env.data

        rdap_mock = _parse_call_result(
            await session.call_tool(
                "osint_whois_rdap_lookup",
                {"target": "kseb-kyc-demo.invalid", "execution_mode": "demo"},
            )
        )
        assert rdap_mock.tainted is True
        assert rdap_mock.provider_mode == ProviderMode.MOCK
        assert rdap_mock.warnings

        # 2. DNS/subdomain enum demo fixture + MOCK fallback
        dns_env = _parse_call_result(
            await session.call_tool(
                "osint_dns_and_subdomain_enum",
                {"domain": "echallan-demo.invalid", "include_crtsh": True, "max_subdomains": 1, "execution_mode": "demo"},
            )
        )
        assert dns_env.tainted is True
        assert dns_env.provider_mode == ProviderMode.DEMO_FIXTURE
        assert set(dns_env.data["records"].keys()) == {"A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"}
        assert len(dns_env.data["crtsh_subdomains"]) == 1

        dns_mock = _parse_call_result(
            await session.call_tool(
                "osint_dns_and_subdomain_enum",
                {"domain": "kseb-kyc-demo.invalid", "execution_mode": "demo"},
            )
        )
        assert dns_mock.tainted is True
        assert dns_mock.provider_mode == ProviderMode.MOCK

        # 3. IP Geo/ASN demo fixture
        geo_env = _parse_call_result(
            await session.call_tool(
                "osint_ip_geo_asn_lookup",
                {"ip": "203.0.113.42", "execution_mode": "demo"},
            )
        )
        assert geo_env.tainted is True
        assert geo_env.provider_mode == ProviderMode.DEMO_FIXTURE
        assert geo_env.data["asn"] == "AS64496"
        assert geo_env.data["country_code"] == "IN"

        # 4. URLScan demo (key absent -> clean MOCK, no KeyError)
        urlscan_env = _parse_call_result(
            await session.call_tool(
                "osint_urlscan_search",
                {"query": "echallan-demo.invalid", "max_results": 5, "execution_mode": "demo"},
            )
        )
        assert urlscan_env.tainted is True
        assert urlscan_env.provider_mode == ProviderMode.MOCK
        assert len(urlscan_env.data["matches"]) == 1

        # 5. VirusTotal demo (clean MOCK)
        vt_env = _parse_call_result(
            await session.call_tool(
                "osint_virustotal_lookup",
                {"ioc_type": "domain", "value": "echallan-demo.invalid", "execution_mode": "demo"},
            )
        )
        assert vt_env.tainted is True
        assert vt_env.provider_mode == ProviderMode.MOCK
        assert "malicious_count" in vt_env.data
        assert "linked_relations" in vt_env.data

        # 6. AbuseIPDB demo (clean MOCK)
        abuse_env = _parse_call_result(
            await session.call_tool(
                "osint_abuseipdb_check",
                {"ip": "203.0.113.42", "max_age_days": 90, "execution_mode": "demo"},
            )
        )
        assert abuse_env.tainted is True
        assert abuse_env.provider_mode == ProviderMode.MOCK
        assert "abuse_confidence_score" in abuse_env.data

        # 7. Code leak substring/case-insensitive matching
        for q in (
            "adhiksha-demo-scam01",
            "adhiksha-demo-scam01-default-rtdb.invalid",
            "DEMO_BUILDER_RAVI",
        ):
            leak_env = _parse_call_result(
                await session.call_tool(
                    "osint_code_leak_search",
                    {"query": q, "max_results": 5, "execution_mode": "demo"},
                )
            )
            assert leak_env.tainted is True
            assert leak_env.provider_mode == ProviderMode.DEMO_FIXTURE
            assert len(leak_env.data["hits"]) == 1
            assert leak_env.data["hits"][0]["author_alias"] == "demo_builder_ravi"

        # 8. Crypto wallet demo fixture (synthetic non-Base58 TRC-20 allowed only in demo)
        crypto_env = _parse_call_result(
            await session.call_tool(
                "osint_crypto_wallet_trace",
                {"chain": "trc20", "address": "TTestDemoWallet00000000000000001", "execution_mode": "demo"},
            )
        )
        assert crypto_env.tainted is True
        assert crypto_env.provider_mode == ProviderMode.DEMO_FIXTURE
        assert crypto_env.data["counterparties"][0]["address"] == "TDemoExchangeHotWallet0000000099"

        # 9. Telegram passive inspect demo fixture
        tg_env = _parse_call_result(
            await session.call_tool(
                "osint_telegram_bot_inspect",
                {"token_sha256": DEMO_TG_SHA256, "execution_mode": "demo"},
            )
        )
        assert tg_env.tainted is True
        assert tg_env.provider_mode == ProviderMode.DEMO_FIXTURE
        assert tg_env.data["check_mode"] == "demo_fixture"
        assert tg_env.data["bot_id_numeric"] == "990000101"


def test_server_defaults() -> None:
    srv = create_server(host="0.0.0.0", port=8103)
    assert srv.name == "mcp-osint-free"
    assert srv.settings.stateless_http is True
    assert srv.settings.port == 8103


async def test_ssrf_guard_blocks_before_http_transport() -> None:
    called = False

    def handler(_req: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(handler)
    with pytest.raises(SSRFBlockedError):
        await safe_http_get_json(
            "https://internal.example/secret",
            transport=transport,
            ssrf_resolver=lambda _h, _p: ["169.254.169.254"],
            execution_mode=ExecutionMode.LIVE,
        )
    assert called is False


async def test_live_rdap_parse_redirect_block_and_whois_fallback() -> None:
    def rdap_handler(req: httpx.Request) -> httpx.Response:
        assert str(req.url) == "https://rdap.org/domain/example.com"
        return httpx.Response(
            200,
            json={
                "status": ["client transfer prohibited"],
                "nameservers": [{"ldhName": "NS1.EXAMPLE.COM"}],
                "events": [
                    {"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"},
                    {"eventAction": "last changed", "eventDate": "2025-02-01T00:00:00Z"},
                    {"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"},
                ],
                "entities": [
                    {
                        "roles": ["registrar"],
                        "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar LLC"]]],
                        "entities": [
                            {
                                "roles": ["abuse"],
                                "vcardArray": ["vcard", [["email", {}, "text", "abuse@example.com"]]],
                            }
                        ],
                    },
                    {
                        "roles": ["registrant"],
                        "vcardArray": [
                            "vcard",
                            [
                                ["fn", {}, "text", "Privacy Proxy Service"],
                                ["adr", {}, "text", ["", "", "", "", "", "", "US"]],
                            ],
                        ],
                    },
                ],
            },
        )

    env = await whois_rdap_lookup(
        "example.com",
        execution_mode="live",
        transport=httpx.MockTransport(rdap_handler),
        ssrf_resolver=_public_resolver,
    )
    assert env.provider_mode == ProviderMode.LIVE
    assert env.tainted is True
    assert env.data["registrar"] == "Example Registrar LLC"
    assert env.data["abuse_email"] == "abuse@example.com"
    assert env.data["nameservers"] == ["ns1.example.com"]
    assert env.data["registrant_country"] == "US"
    assert env.data["privacy_protected"] is True

    # Redirect to metadata IP must be blocked immediately without calling fallback.
    fallback_called = False

    def whois_stub(_domain: str) -> dict[str, Any]:
        nonlocal fallback_called
        fallback_called = True
        return {"registrar": "ShouldNotRun"}

    def redirect_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})

    blocked_env = await whois_rdap_lookup(
        "example.com",
        execution_mode="live",
        transport=httpx.MockTransport(redirect_handler),
        ssrf_resolver=_public_resolver,
        whois_fallback=whois_stub,
    )
    assert blocked_env.error_code == "SSRF_BLOCKED"
    assert fallback_called is False

    # HTTP 500 triggers python-whois fallback.
    def fail_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="upstream error")

    fb_env = await whois_rdap_lookup(
        "example.com",
        execution_mode="live",
        transport=httpx.MockTransport(fail_handler),
        ssrf_resolver=_public_resolver,
        whois_fallback=lambda dom: {
            "registrar": f"Fallback WHOIS ({dom})",
            "created_at": "2022-01-01T00:00:00",
            "updated_at": None,
            "expires_at": None,
            "nameservers": ["a.iana-servers.net"],
            "status": ["ok"],
            "registrant_country": "US",
            "privacy_protected": False,
            "abuse_email": "abuse@example.com",
        },
    )
    assert fb_env.provider_mode == ProviderMode.LIVE
    assert fb_env.data["registrar"] == "Fallback WHOIS (example.com)"
    assert fb_env.warnings


async def test_live_dns_cdn_and_crtsh() -> None:
    async def fake_dns(domain: str, rtype: str) -> list[str]:
        assert domain == "example.org"
        return {
            "A": ["93.184.216.34"],
            "NS": ["ns1.cloudflare.com", "ns2.cloudflare.com"],
            "TXT": ["v=spf1 -all"],
        }.get(rtype, [])

    def crtsh_handler(req: httpx.Request) -> httpx.Response:
        assert req.url.host == "crt.sh"
        assert req.url.params.get("output") == "json"
        return httpx.Response(
            200,
            json=[
                {
                    "issuer_name": "C=US, O=Let's Encrypt, CN=R10",
                    "name_value": "*.example.org\napp.example.org\nother.evil.com",
                },
                {
                    "issuer_name": "C=US, O=Let's Encrypt, CN=R10",
                    "name_value": "portal.example.org\nadmin.example.org",
                },
            ],
        )

    env = await dns_and_subdomain_enum(
        "example.org",
        include_crtsh=True,
        max_subdomains=2,
        execution_mode="live",
        transport=httpx.MockTransport(crtsh_handler),
        ssrf_resolver=_public_resolver,
        dns_query_fn=fake_dns,
    )
    assert env.provider_mode == ProviderMode.LIVE
    assert env.tainted is True
    assert env.data["cdn_provider_detected"] == "Cloudflare"
    assert env.data["crtsh_subdomains"] == ["example.org", "app.example.org"]
    assert "other.evil.com" not in env.data["crtsh_subdomains"]
    assert env.data["cert_issuers_history"] == ["C=US, O=Let's Encrypt, CN=R10"]


async def test_live_ip_geo_asn_validation_and_fallbacks(tmp_path: Path) -> None:
    bad = await ip_geo_asn_lookup("not-an-ip", execution_mode="live")
    assert bad.error_code == "INVALID_IP"
    assert bad.tainted is True

    fake_mmdb = tmp_path / "GeoLite2-City.mmdb"
    fake_mmdb.write_bytes(b"stub")

    async def fake_cymru(qname: str, _rtype: str) -> list[str]:
        if qname == "34.216.184.93.origin.asn.cymru.com":
            return ["15133 | 93.184.216.0/24 | US | arin | 2012-01-01"]
        if qname == "AS15133.asn.cymru.com":
            return ["15133 | US | arin | 2005-01-01 | EDGECAST - MCI Communications, US"]
        return []

    def ipapi_handler(req: httpx.Request) -> httpx.Response:
        assert req.url.host == "ip-api.com"
        return httpx.Response(
            200,
            json={
                "status": "success",
                "countryCode": "US",
                "regionName": "Massachusetts",
                "city": "Norwell",
                "isp": "Edgecast Inc.",
                "org": "Fastly CDN",
                "as": "AS15133 Edgecast Inc.",
                "hosting": True,
            },
        )

    env = await ip_geo_asn_lookup(
        "93.184.216.34",
        execution_mode="live",
        transport=httpx.MockTransport(ipapi_handler),
        ssrf_resolver=_public_resolver,
        cymru_txt_fn=fake_cymru,
        mmdb_path=str(fake_mmdb),
        mmdb_reader_fn=lambda _ip, _p: {"country_code": "US", "region": "MA"},
    )
    assert env.provider_mode == ProviderMode.LIVE
    assert env.data["asn"] == "AS15133"
    assert env.data["as_org"] == "EDGECAST - MCI Communications, US"
    assert env.data["city"] == "Norwell"
    assert env.data["is_cloud_or_cdn"] is True


async def test_live_urlscan_vt_and_abuseipdb(monkeypatch: pytest.MonkeyPatch) -> None:
    # Unconfigured VT & AbuseIPDB return UNCONFIGURED with zero HTTP calls.
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)
    called = False

    def fail_if_called(_req: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(500)

    vt_missing = await virustotal_lookup(
        "domain",
        "example.com",
        execution_mode="live",
        transport=httpx.MockTransport(fail_if_called),
        ssrf_resolver=_public_resolver,
    )
    assert vt_missing.provider_mode == ProviderMode.UNCONFIGURED
    assert vt_missing.error_code == "API_KEY_UNCONFIGURED"
    assert vt_missing.tainted is True

    ab_missing = await abuseipdb_check(
        "93.184.216.34",
        execution_mode="live",
        transport=httpx.MockTransport(fail_if_called),
        ssrf_resolver=_public_resolver,
    )
    assert ab_missing.provider_mode == ProviderMode.UNCONFIGURED
    assert ab_missing.error_code == "API_KEY_UNCONFIGURED"
    assert called is False

    # Configured URLScan, VT v3, AbuseIPDB v2 verify headers, parsing, and key non-leakage.
    fake_urlscan_key = "fake-urlscan-secret-999"
    fake_vt_key = "fake-vt-secret-key-888"
    fake_abuse_key = "fake-abuse-secret-key-777"

    def threat_handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "urlscan.io":
            assert req.headers.get("API-Key") == fake_urlscan_key
            assert req.url.params.get("q") == "domain:example.com"
            assert req.url.params.get("size") == "3"
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "_id": "scan-1",
                            "screenshot": "https://urlscan.io/screenshots/scan-1.png",
                            "task": {"time": "2026-12-01T00:00:00Z"},
                            "page": {
                                "url": "https://example.com/login",
                                "ip": "93.184.216.34",
                                "asn": "AS15133",
                                "domain": "example.com",
                            },
                        }
                    ]
                },
            )
        if req.url.host == "www.virustotal.com":
            assert req.headers.get("x-apikey") == fake_vt_key
            expected_url_id = base64.urlsafe_b64encode(b"https://example.com/phish").decode().rstrip("=")
            assert req.url.path == f"/api/v3/urls/{expected_url_id}"
            return httpx.Response(
                200,
                json={
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {"malicious": 7, "suspicious": 2, "harmless": 55},
                            "reputation": -14,
                            "last_analysis_date": 1767000000,
                            "tags": ["phishing"],
                        },
                        "relationships": {
                            "contacted_ips": {"data": [{"type": "ip_address", "id": "93.184.216.34"}]}
                        },
                    }
                },
            )
        if req.url.host == "api.abuseipdb.com":
            assert req.headers.get("Key") == fake_abuse_key
            assert req.url.params.get("ipAddress") == "93.184.216.34"
            assert req.url.params.get("maxAgeInDays") == "30"
            return httpx.Response(
                200,
                json={
                    "data": {
                        "abuseConfidenceScore": 84,
                        "totalReports": 21,
                        "numDistinctUsers": 9,
                        "usageType": "Data Center/Web Hosting/Transit",
                        "domain": "example.com",
                        "lastReportedAt": "2026-12-20T12:00:00Z",
                    }
                },
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(threat_handler)
    us_env = await urlscan_search(
        "domain:example.com",
        max_results=3,
        execution_mode="live",
        transport=transport,
        ssrf_resolver=_public_resolver,
        api_key=fake_urlscan_key,
    )
    assert us_env.provider_mode == ProviderMode.LIVE
    assert us_env.data["matches"][0]["scan_id"] == "scan-1"
    assert fake_urlscan_key not in us_env.model_dump_json()

    vt_env = await virustotal_lookup(
        "url",
        "https://example.com/phish",
        execution_mode="live",
        transport=transport,
        ssrf_resolver=_public_resolver,
        api_key=fake_vt_key,
    )
    assert vt_env.provider_mode == ProviderMode.LIVE
    assert vt_env.data["malicious_count"] == 7
    assert vt_env.data["linked_relations"][0]["id"] == "93.184.216.34"
    assert fake_vt_key not in vt_env.model_dump_json()

    ab_env = await abuseipdb_check(
        "93.184.216.34",
        max_age_days=30,
        execution_mode="live",
        transport=transport,
        ssrf_resolver=_public_resolver,
        api_key=fake_abuse_key,
    )
    assert ab_env.provider_mode == ProviderMode.LIVE
    assert ab_env.data["abuse_confidence_score"] == 84
    assert ab_env.data["total_reports"] == 21
    assert fake_abuse_key not in ab_env.model_dump_json()

    # Error responses also scrub secret keys.
    def vt_err(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(401, text=f"bad key {fake_vt_key}")

    vt_err_env = await virustotal_lookup(
        "ip",
        "93.184.216.34",
        execution_mode="live",
        transport=httpx.MockTransport(vt_err),
        ssrf_resolver=_public_resolver,
        api_key=fake_vt_key,
    )
    assert vt_err_env.error_code == "VT_AUTH_FAILED"
    assert fake_vt_key not in vt_err_env.model_dump_json()


async def test_live_code_leak_github_redaction_rate_limit_and_custom_provider(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)

    # Unauthenticated 403 returns UNCONFIGURED gap.
    rl_transport = httpx.MockTransport(lambda _req: httpx.Response(403, json={"message": "rate limit"}))
    rl_env = await code_leak_search(
        "adhiksha-demo-scam01",
        execution_mode="live",
        transport=rl_transport,
        ssrf_resolver=_public_resolver,
    )
    assert rl_env.provider_mode == ProviderMode.UNCONFIGURED
    assert rl_env.error_code == "GITHUB_RATE_LIMITED_UNAUTHENTICATED"

    # Authenticated GitHub code search redacts embedded secrets in excerpt.
    fake_gh_token = "ghp_SyntheticTestToken000000000000000123"
    leaked_tg = "bot990000101:LEAKED_FAKE_TOKEN_VALUE_123456"

    def gh_handler(req: httpx.Request) -> httpx.Response:
        assert req.url.host == "api.github.com"
        assert req.headers.get("Authorization") == f"Bearer {fake_gh_token}"
        return httpx.Response(
            200,
            json={
                "items": [
                    {
                        "name": "config.js",
                        "path": "src/config.js",
                        "html_url": "https://github.com/testorg/panel/blob/main/src/config.js",
                        "repository": {
                            "full_name": "testorg/panel",
                            "updated_at": "2026-12-01T00:00:00Z",
                            "owner": {"login": "testactor"},
                        },
                        "text_matches": [
                            {"fragment": f"const TG_TOKEN = '{leaked_tg}';"}
                        ],
                    }
                ]
            },
        )

    gh_env = await code_leak_search(
        "TG_TOKEN",
        execution_mode="live",
        transport=httpx.MockTransport(gh_handler),
        ssrf_resolver=_public_resolver,
        github_token=fake_gh_token,
    )
    assert gh_env.provider_mode == ProviderMode.LIVE
    assert len(gh_env.data["hits"]) == 1
    assert leaked_tg not in gh_env.model_dump_json()
    assert fake_gh_token not in gh_env.model_dump_json()
    assert "sha256:" in gh_env.data["hits"][0]["matched_excerpt_redacted"]

    # Custom pluggable CodeLeakProvider protocol works cleanly.
    class FakeLeakProvider:
        provider_name = "custom_paste"

        async def search(
            self,
            query: str,
            *,
            max_results: int,
            execution_mode: ExecutionMode,
            transport: httpx.AsyncBaseTransport | None = None,
            ssrf_resolver: Any = None,
        ) -> CodeLeakSearchResult:
            return CodeLeakSearchResult(
                hits=[
                    {
                        "platform": "custom_paste",
                        "repo_or_paste_id": "paste-42",
                        "url": "https://paste.example/42",
                        "author_alias": "anon",
                        "matched_excerpt_redacted": f"match={query}",
                        "timestamp": "2026-12-01T00:00:00Z",
                    }
                ][:max_results],
                provider_mode=ProviderMode.LIVE,
            )

    custom_env = await code_leak_search("marker", execution_mode="live", provider=FakeLeakProvider())
    assert custom_env.provider_mode == ProviderMode.LIVE
    assert custom_env.data["hits"][0]["platform"] == "custom_paste"


async def test_live_crypto_wallet_trace_validation_and_explorers() -> None:
    # Synthetic demo TRC-20 wallet MUST be rejected in live mode.
    rejected = await crypto_wallet_trace(
        "trc20",
        "TTestDemoWallet00000000000000001",
        execution_mode="live",
    )
    assert rejected.error_code == "INVALID_WALLET_ADDRESS"
    assert rejected.tainted is True

    btc_addr = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
    eth_addr = "0x742d35cc6634c0532925a3b844bc454e4438f44e"
    tron_addr = "TNPeeaaFB7K9cmo4uQpcU32zGK8G1NYqeL"
    fake_trongrid_key = "fake-trongrid-key-555"

    def explorer_handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "blockstream.info" and req.url.path.endswith(f"/address/{btc_addr}"):
            return httpx.Response(
                200,
                json={
                    "chain_stats": {"funded_txo_sum": 200_000_000, "spent_txo_sum": 50_000_000, "tx_count": 2},
                    "mempool_stats": {"tx_count": 0},
                },
            )
        if req.url.host == "blockstream.info" and req.url.path.endswith("/txs"):
            return httpx.Response(
                200,
                json=[
                    {
                        "txid": "btc_tx_1",
                        "status": {"block_time": 1767000000},
                        "vin": [{"prevout": {"scriptpubkey_address": btc_addr, "value": 200_000_000}}],
                        "vout": [{"scriptpubkey_address": "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "value": 50_000_000}],
                    }
                ],
            )
        if req.url.host == "eth.blockscout.com" and req.url.path.endswith("/transactions"):
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "hash": "0xeth1",
                            "from": {"hash": eth_addr},
                            "to": {"hash": "0x1111111111111111111111111111111111111111", "name": "DemoCEX"},
                            "value": "500000000000000000",
                            "timestamp": "2026-12-20T10:00:00Z",
                        }
                    ]
                },
            )
        if req.url.host == "eth.blockscout.com":
            return httpx.Response(200, json={"coin_balance": "1500000000000000000", "tx_count": 5})
        if req.url.host == "apilist.tronscanapi.com" and "accountv2" in req.url.path:
            return httpx.Response(
                200,
                json={
                    "balance": 10_000_000,
                    "totalTransactionCount": 4,
                    "trc20token_balances": [{"tokenAbbr": "USDT", "tokenDecimal": 6, "balance": "250000000"}],
                },
            )
        if req.url.host == "apilist.tronscanapi.com" and "transfers" in req.url.path:
            return httpx.Response(
                200,
                json={
                    "token_transfers": [
                        {
                            "transaction_id": "tron_tx_1",
                            "from_address": "TV6MuMXfmLbBqPZvBHdwFsDnQeVfnmiuSi",
                            "to_address": tron_addr,
                            "quant": "100000000",
                            "block_ts": 1767000000000,
                            "tokenInfo": {"tokenAbbr": "USDT", "tokenDecimal": 6},
                            "from_address_tag": {"from_address_tag": "HotWallet"},
                        }
                    ]
                },
            )
        if req.url.host == "api.trongrid.io":
            assert req.headers.get("TRON-PRO-API-KEY") == fake_trongrid_key
            return httpx.Response(
                200,
                json={
                    "data": [
                        {
                            "transaction_id": "tg_tx_1",
                            "from": tron_addr,
                            "to": "TV6MuMXfmLbBqPZvBHdwFsDnQeVfnmiuSi",
                            "value": "42000000",
                            "block_timestamp": 1767000000000,
                            "token_info": {"symbol": "USDT", "decimals": 6},
                        }
                    ]
                },
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(explorer_handler)

    btc_env = await crypto_wallet_trace(
        "btc", btc_addr, execution_mode="live", transport=transport, ssrf_resolver=_public_resolver
    )
    assert btc_env.provider_mode == ProviderMode.LIVE
    assert btc_env.data["balance"] == "1.5 BTC"
    assert btc_env.data["counterparties"][0]["direction"] == "outbound"
    assert btc_env.data["counterparties"][0]["value"] == "0.5 BTC"

    eth_env = await crypto_wallet_trace(
        "eth",
        eth_addr,
        execution_mode="live",
        transport=transport,
        ssrf_resolver=_public_resolver,
        etherscan_api_key="",
    )
    assert eth_env.provider_mode == ProviderMode.LIVE
    assert eth_env.data["balance"] == "1.5 ETH"
    assert eth_env.data["counterparties"][0]["known_exchange_tag"] == "DemoCEX"

    tronscan_env = await crypto_wallet_trace(
        "trc20",
        tron_addr,
        execution_mode="live",
        transport=transport,
        ssrf_resolver=_public_resolver,
        trongrid_api_key="",
    )
    assert tronscan_env.provider_mode == ProviderMode.LIVE
    assert tronscan_env.data["balance"] == "250 USDT"
    assert tronscan_env.data["counterparties"][0]["known_exchange_tag"] == "HotWallet"

    trongrid_env = await crypto_wallet_trace(
        "trc20",
        tron_addr,
        execution_mode="live",
        transport=transport,
        ssrf_resolver=_public_resolver,
        trongrid_api_key=fake_trongrid_key,
    )
    assert trongrid_env.provider_mode == ProviderMode.LIVE
    assert trongrid_env.data["counterparties"][0]["value"] == "42 USDT"
    assert fake_trongrid_key not in trongrid_env.model_dump_json()


async def test_telegram_getme_only_gate_vault_and_token_scrubbing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Hard safety invariant: only getMe is allowed.
    assert frozenset({"getMe"}) == ALLOWED_TELEGRAM_METHODS
    for forbidden in ("sendMessage", "getUpdates", "deleteWebhook", "setWebhook"):
        with pytest.raises(ValueError, match="Disallowed Telegram API method"):
            _build_telegram_api_url(SYNTH_BOT_TOKEN, forbidden)

    token_hash = hash_secret(SYNTH_BOT_TOKEN)
    vault = EvidenceVault(tmp_path / "vault")
    blob = vault.put_bytes(SYNTH_BOT_TOKEN.encode("utf-8"))

    # 1. Flag false -> gated_disabled, zero outbound HTTP.
    monkeypatch.setenv("ENABLE_LIVE_TELEGRAM_PASSIVE_CHECK", "false")
    called = False

    def fail_if_called(_req: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200)

    gated = await telegram_bot_inspect(
        token_hash,
        vault_token_ref=blob.vault_relpath,
        execution_mode="live",
        transport=httpx.MockTransport(fail_if_called),
        ssrf_resolver=_public_resolver,
        vault_dir=tmp_path / "vault",
    )
    assert gated.provider_mode == ProviderMode.UNCONFIGURED
    assert gated.data["check_mode"] == "gated_disabled"
    assert gated.tainted is True
    assert called is False

    # 2. Path traversal rejected cleanly.
    traversal = await telegram_bot_inspect(
        token_hash,
        vault_token_ref="../../etc/passwd",
        execution_mode="live",
        transport=httpx.MockTransport(fail_if_called),
        ssrf_resolver=_public_resolver,
        vault_dir=tmp_path / "vault",
        enable_live_check=True,
    )
    assert traversal.error_code == "VAULT_REF_INVALID"
    assert called is False

    # 3. Hash mismatch rejected cleanly.
    mismatch = await telegram_bot_inspect(
        "a" * 64,
        vault_token_ref=blob.vault_relpath,
        execution_mode="live",
        transport=httpx.MockTransport(fail_if_called),
        ssrf_resolver=_public_resolver,
        vault_dir=tmp_path / "vault",
        enable_live_check=True,
    )
    assert mismatch.error_code == "TOKEN_HASH_MISMATCH"
    assert called is False

    # 4. Valid live passive getMe check succeeds and never leaks token.
    def getme_ok(req: httpx.Request) -> httpx.Response:
        assert req.method == "GET"
        assert req.url.host == "api.telegram.org"
        assert req.url.path == f"/bot{SYNTH_BOT_TOKEN}/getMe"
        return httpx.Response(
            200,
            json={
                "ok": True,
                "result": {
                    "id": 123456789,
                    "username": "synth_check_bot",
                    "first_name": "Synth Check",
                    "can_join_groups": False,
                },
            },
        )

    ok_env = await telegram_bot_inspect(
        token_hash,
        vault_token_ref=blob.vault_relpath,
        execution_mode="live",
        transport=httpx.MockTransport(getme_ok),
        ssrf_resolver=_public_resolver,
        vault_dir=tmp_path / "vault",
        enable_live_check=True,
    )
    assert ok_env.provider_mode == ProviderMode.LIVE
    assert ok_env.tainted is True
    assert ok_env.data["check_mode"] == "passive_getMe"
    assert ok_env.data["bot_id_numeric"] == "123456789"
    assert SYNTH_BOT_TOKEN not in ok_env.model_dump_json()

    # 5. HTTP 500 echoing raw token MUST scrub token completely.
    err500 = await telegram_bot_inspect(
        token_hash,
        vault_token_ref=blob.vault_relpath,
        execution_mode="live",
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(500, text=f"crash on /bot{SYNTH_BOT_TOKEN}/getMe")
        ),
        ssrf_resolver=_public_resolver,
        vault_dir=tmp_path / "vault",
        enable_live_check=True,
    )
    assert err500.error_code == "TELEGRAM_GETME_FAILED"
    assert SYNTH_BOT_TOKEN not in err500.model_dump_json()
    assert SYNTH_BOT_TOKEN.split(":", 1)[1] not in err500.model_dump_json()

    # 6. Network exception containing raw token URL MUST scrub token completely.
    def boom(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(f"Failed connecting to https://api.telegram.org/bot{SYNTH_BOT_TOKEN}/getMe")

    err_net = await telegram_bot_inspect(
        token_hash,
        vault_token_ref=blob.vault_relpath,
        execution_mode="live",
        transport=httpx.MockTransport(boom),
        ssrf_resolver=_public_resolver,
        vault_dir=tmp_path / "vault",
        enable_live_check=True,
    )
    assert err_net.error_code == "TELEGRAM_GETME_FAILED"
    assert SYNTH_BOT_TOKEN not in err_net.model_dump_json()
    assert SYNTH_BOT_TOKEN.split(":", 1)[1] not in err_net.model_dump_json()


async def test_live_rdap_ip_etherscan_and_edge_cases() -> None:
    def ip_rdap_handler(req: httpx.Request) -> httpx.Response:
        assert str(req.url) == "https://rdap.org/ip/93.184.216.34"
        return httpx.Response(200, json={"country": "US", "status": ["active"], "entities": []})

    ip_env = await whois_rdap_lookup(
        "93.184.216.34",
        execution_mode="live",
        transport=httpx.MockTransport(ip_rdap_handler),
        ssrf_resolver=_public_resolver,
    )
    assert ip_env.provider_mode == ProviderMode.LIVE
    assert ip_env.data["registrant_country"] == "US"
    assert ip_env.data["status"] == ["active"]

    eth_addr = "0x742d35cc6634c0532925a3b844bc454e4438f44e"
    fake_es_key = "fake-etherscan-secret-321"

    def etherscan_handler(req: httpx.Request) -> httpx.Response:
        assert req.url.host == "api.etherscan.io"
        assert req.url.params.get("apikey") == fake_es_key
        if req.url.params.get("action") == "balance":
            return httpx.Response(200, json={"status": "1", "result": "2000000000000000000"})
        return httpx.Response(
            200,
            json={
                "status": "1",
                "result": [
                    {
                        "hash": "0xtx1",
                        "from": "0x2222222222222222222222222222222222222222",
                        "to": eth_addr,
                        "value": "1000000000000000000",
                        "timeStamp": "1767000000",
                    },
                    {
                        "hash": "0xtx2",
                        "from": eth_addr,
                        "to": "0x3333333333333333333333333333333333333333",
                        "value": "500000000000000000",
                        "timeStamp": "1767000100",
                    },
                ],
            },
        )

    es_env = await crypto_wallet_trace(
        "eth",
        eth_addr,
        max_txs=1,
        execution_mode="live",
        transport=httpx.MockTransport(etherscan_handler),
        ssrf_resolver=_public_resolver,
        etherscan_api_key=fake_es_key,
    )
    assert es_env.provider_mode == ProviderMode.LIVE
    assert es_env.data["balance"] == "2 ETH"
    assert len(es_env.data["counterparties"]) == 1
    assert es_env.data["counterparties"][0]["direction"] == "inbound"
    assert fake_es_key not in es_env.model_dump_json()

    # Invalid execution_mode and empty code_leak query fail cleanly with tainted=True.
    bad_mode = await urlscan_search("example.com", execution_mode="bogus")
    assert bad_mode.error_code == "INVALID_EXECUTION_MODE"
    assert bad_mode.tainted is True

    empty_leak = await code_leak_search("   ", execution_mode="demo")
    assert empty_leak.error_code == "INVALID_QUERY"
    assert empty_leak.tainted is True

