"""Integration and security tests for mcp_servers.mcp_govt_adapters (all 7 FastMCP tools)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from mcp.shared.memory import create_connected_server_and_client_session
from mcp_servers.common.envelope import ToolEnvelope, canonical_output_sha256
from mcp_servers.mcp_govt_adapters.interfaces import (
    AdapterError,
    AdapterUnconfiguredError,
    BankUPIMuleAdapter,
    I4CRegistryAdapter,
    TelecomCDRAdapter,
)
from mcp_servers.mcp_govt_adapters.live_stubs.custom_agency_template import (
    CustomAgencyBankUPIMuleAdapter,
    CustomAgencyI4CRegistryAdapter,
    CustomAgencyTelecomCDRAdapter,
)
from mcp_servers.mcp_govt_adapters.live_stubs.shodan_censys_live import (
    ShodanCensysLiveAdapter,
)
from mcp_servers.mcp_govt_adapters.mock_providers import MockBankUPIMuleAdapter
from mcp_servers.mcp_govt_adapters.registry import (
    MAX_CONFIG_BYTES,
    AdapterRegistry,
    validate_module_path,
)
from mcp_servers.mcp_govt_adapters.server import mcp, set_registry

from adhiksha.schemas.enums import ExecutionMode, ProviderMode

EXPECTED_TOOLS = {
    "govt_shodan_censys_host_lookup",
    "govt_shodan_favicon_pivot",
    "govt_passive_dns_history",
    "govt_bank_upi_mule_trace",
    "govt_telecom_cdr_ipdr_query",
    "govt_i4c_suspect_registry_lookup",
    "govt_list_adapter_capabilities",
}

_SECRET_ENV_KEYS = (
    "SHODAN_API_KEY",
    "CENSYS_API_ID",
    "CENSYS_API_SECRET",
    "GOVT_ADAPTERS_CONFIG",
    "GOVT_ADAPTERS_ALLOWED_MODULE_PREFIXES",
    "AGENCY_BANK_UPI_BASE_URL",
    "AGENCY_BANK_UPI_API_TOKEN",
    "AGENCY_TELECOM_CDR_BASE_URL",
    "AGENCY_TELECOM_CDR_API_TOKEN",
    "AGENCY_I4C_BASE_URL",
    "AGENCY_I4C_API_TOKEN",
)


@pytest.fixture(autouse=True)
def _clean_env_and_registry(monkeypatch: pytest.MonkeyPatch) -> Any:
    for key in _SECRET_ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("EXECUTION_MODE", "demo")
    set_registry(None)
    yield
    set_registry(None)


def _parse_envelope(result: Any) -> ToolEnvelope:
    payload: Any = result.structuredContent
    if payload is None:
        assert result.content, "Expected structuredContent or text content in MCP tool result"
        payload = json.loads(result.content[0].text)
    env = ToolEnvelope.model_validate(payload)
    assert env.raw_output_sha256 == canonical_output_sha256(env.data)
    return env


@pytest.mark.asyncio
async def test_lists_exact_seven_tools() -> None:
    async with create_connected_server_and_client_session(mcp) as session:
        listing = await session.list_tools()
        names = {tool.name for tool in listing.tools}
        assert names == EXPECTED_TOOLS
        assert len(listing.tools) == 7


@pytest.mark.asyncio
async def test_all_seven_tools_in_demo_mode() -> None:
    async with create_connected_server_and_client_session(mcp) as session:
        # 1. Shodan/Censys host lookup — seeded hit vs unseeded IP
        host_env = _parse_envelope(
            await session.call_tool(
                "govt_shodan_censys_host_lookup",
                {"ip": "203.0.113.42", "execution_mode": "demo"},
            )
        )
        assert host_env.provider_mode == ProviderMode.DEMO_FIXTURE
        assert host_env.tainted is True
        assert host_env.error is None
        assert host_env.data["open_ports"] == [80, 443, 8090]
        assert "echallan-demo.invalid" in host_env.data["hostnames"]
        assert "kseb-kyc-demo.invalid" in host_env.data["hostnames"]
        assert host_env.data["asn"] == "AS64496"

        miss_host = _parse_envelope(
            await session.call_tool(
                "govt_shodan_censys_host_lookup",
                {"ip": "198.51.100.7", "execution_mode": "demo"},
            )
        )
        assert miss_host.provider_mode == ProviderMode.MOCK
        assert miss_host.data["open_ports"] == []

        # 2. Favicon MMH3 pivot — absent from JSON so returns ProviderMode.MOCK
        fav_env = _parse_envelope(
            await session.call_tool(
                "govt_shodan_favicon_pivot",
                {"favicon_mmh3": "1465214680", "max_results": 15, "execution_mode": "demo"},
            )
        )
        assert fav_env.provider_mode == ProviderMode.MOCK
        assert fav_env.tainted is True
        domains = {h["domain"] for h in fav_env.data["matching_hosts"]}
        assert domains == {"echallan-demo.invalid", "kseb-kyc-demo.invalid"}
        assert all(h["ip"] == "203.0.113.42" for h in fav_env.data["matching_hosts"])

        fav_limited = _parse_envelope(
            await session.call_tool(
                "govt_shodan_favicon_pivot",
                {"favicon_mmh3": "1465214680", "max_results": 1, "execution_mode": "demo"},
            )
        )
        assert len(fav_limited.data["matching_hosts"]) == 1

        # 3. Passive DNS history — direct domain, IP, and reverse-index domain hit
        pdns_dom = _parse_envelope(
            await session.call_tool(
                "govt_passive_dns_history",
                {"indicator": "echallan-demo.invalid", "indicator_type": "domain"},
            )
        )
        assert pdns_dom.provider_mode == ProviderMode.DEMO_FIXTURE
        assert pdns_dom.tainted is True
        assert pdns_dom.data["resolutions"][0]["ip"] == "203.0.113.42"

        pdns_ip = _parse_envelope(
            await session.call_tool(
                "govt_passive_dns_history",
                {"indicator": "203.0.113.42", "indicator_type": "ip"},
            )
        )
        assert pdns_ip.provider_mode == ProviderMode.DEMO_FIXTURE
        assert {r["domain"] for r in pdns_ip.data["resolutions"]} == {
            "echallan-demo.invalid",
            "kseb-kyc-demo.invalid",
        }

        pdns_secondary = _parse_envelope(
            await session.call_tool(
                "govt_passive_dns_history",
                {"indicator": "kseb-kyc-demo.invalid", "indicator_type": "domain"},
            )
        )
        assert pdns_secondary.provider_mode == ProviderMode.DEMO_FIXTURE
        assert pdns_secondary.data["resolutions"][0]["ip"] == "203.0.113.42"

        # 4. Bank/UPI mule trail — both VPAs converge on DEMO0000101:ACCT_HASH_AGG_01
        util_mule = _parse_envelope(
            await session.call_tool(
                "govt_bank_upi_mule_trace",
                {"identifier": "demo.utility.pay@okfake", "id_type": "upi_id", "max_hops": 3},
            )
        )
        assert util_mule.provider_mode == ProviderMode.DEMO_FIXTURE
        assert util_mule.tainted is True
        assert util_mule.data["kyc_status"] == "requires_sec_94_bnss"
        assert util_mule.data["ifsc"] == "DEMO0000101"
        edges_util = {(t["from_id"], t["to_id"], t["amount_inr"]) for t in util_mule.data["transfers"]}
        assert ("demo.utility.pay@okfake", "DEMO0000101:ACCT_HASH_AGG_01", 48500) in edges_util
        assert (
            "DEMO0000101:ACCT_HASH_AGG_01",
            "TTestDemoWallet00000000000000001",
            61000,
        ) in edges_util

        task_mule = _parse_envelope(
            await session.call_tool(
                "govt_bank_upi_mule_trace",
                {"identifier": "demo.task.mule@okfake", "id_type": "upi_id", "max_hops": 1},
            )
        )
        assert task_mule.provider_mode == ProviderMode.DEMO_FIXTURE
        assert task_mule.data["kyc_status"] == "requires_sec_94_bnss"
        assert task_mule.data["transfers"] == [
            {
                "from_id": "demo.task.mule@okfake",
                "to_id": "DEMO0000101:ACCT_HASH_AGG_01",
                "amount_inr": 12500,
                "layer": 2,
                "txn_count": 1,
                "timestamp_window": "2026-12-28",
            }
        ]

        unseeded_mule = _parse_envelope(
            await session.call_tool(
                "govt_bank_upi_mule_trace",
                {"identifier": "nobody@okfake", "id_type": "upi_id"},
            )
        )
        assert unseeded_mule.provider_mode == ProviderMode.MOCK
        assert unseeded_mule.data["kyc_status"] == "requires_sec_94_bnss"
        assert unseeded_mule.data["transfers"] == []

        # 5. Telecom CDR/IPDR — hyphenated phone normalizes to +919000000101
        cdr_env = _parse_envelope(
            await session.call_tool(
                "govt_telecom_cdr_ipdr_query",
                {"msisdn_or_ip": "+91-9000000101", "query_type": "cdr", "window_hours": 72},
            )
        )
        assert cdr_env.provider_mode == ProviderMode.DEMO_FIXTURE
        assert cdr_env.tainted is True
        assert cdr_env.data["kyc_status"] == "requires_sec_94_bnss"
        assert cdr_env.data["operator_circle"] == "Kerala (Demo TSP)"
        assert cdr_env.data["co_located_numbers_count"] == 3

        cdr_miss = _parse_envelope(
            await session.call_tool(
                "govt_telecom_cdr_ipdr_query",
                {"msisdn_or_ip": "+91-9876543210", "query_type": "cdr"},
            )
        )
        assert cdr_miss.provider_mode == ProviderMode.MOCK
        assert cdr_miss.data["kyc_status"] == "requires_sec_94_bnss"

        # 6. I4C suspect registry lookup
        i4c_util = _parse_envelope(
            await session.call_tool(
                "govt_i4c_suspect_registry_lookup",
                {"ioc_type": "upi_id", "value": "demo.utility.pay@okfake"},
            )
        )
        assert i4c_util.provider_mode == ProviderMode.DEMO_FIXTURE
        assert i4c_util.tainted is True
        assert i4c_util.data["matched_complaints_count"] == 14
        assert i4c_util.data["reported_loss_inr"] == 420000
        assert "DEMO-NCRP-2026-1001" in i4c_util.data["linked_ack_ids"]

        i4c_task = _parse_envelope(
            await session.call_tool(
                "govt_i4c_suspect_registry_lookup",
                {"ioc_type": "upi_id", "value": "demo.task.mule@okfake"},
            )
        )
        assert i4c_task.provider_mode == ProviderMode.DEMO_FIXTURE
        assert i4c_task.data["matched_complaints_count"] == 6

        # 7. Capabilities introspection (untainted)
        caps_env = _parse_envelope(await session.call_tool("govt_list_adapter_capabilities", {}))
        assert caps_env.provider_mode == ProviderMode.LIVE
        assert caps_env.tainted is False
        adapters = caps_env.data["adapters"]
        assert len(adapters) == 5
        by_name = {item["name"]: item for item in adapters}
        assert set(by_name) == {
            "shodan_censys",
            "passive_dns",
            "bank_upi_mule",
            "telecom_cdr",
            "i4c_registry",
        }
        assert by_name["shodan_censys"]["requires_legal_authority"] is False
        assert by_name["bank_upi_mule"]["requires_legal_authority"] is True
        assert by_name["telecom_cdr"]["requires_legal_authority"] is True
        assert by_name["i4c_registry"]["requires_legal_authority"] is True
        for entry in adapters:
            assert set(entry) == {
                "name",
                "interface",
                "provider_mode",
                "configured_keys_present",
                "requires_legal_authority",
            }
            assert entry["configured_keys_present"] == []


@pytest.mark.asyncio
async def test_live_mode_fails_closed_without_fake_data() -> None:
    calls = [
        ("govt_shodan_censys_host_lookup", {"ip": "203.0.113.42", "execution_mode": "live"}),
        ("govt_shodan_favicon_pivot", {"favicon_mmh3": "1465214680", "execution_mode": "live"}),
        (
            "govt_passive_dns_history",
            {"indicator": "echallan-demo.invalid", "indicator_type": "domain", "execution_mode": "live"},
        ),
        (
            "govt_bank_upi_mule_trace",
            {"identifier": "demo.utility.pay@okfake", "id_type": "upi_id", "execution_mode": "live"},
        ),
        (
            "govt_telecom_cdr_ipdr_query",
            {"msisdn_or_ip": "+91-9000000101", "query_type": "cdr", "execution_mode": "live"},
        ),
        (
            "govt_i4c_suspect_registry_lookup",
            {"ioc_type": "upi_id", "value": "demo.utility.pay@okfake", "execution_mode": "live"},
        ),
    ]
    forbidden_markers = (
        "Kochi",
        "Demo Cooperative Bank",
        "Kerala (Demo TSP)",
        "DEMO0000101",
        "203.0.113.42",
        "DEMO-NCRP-2026-1001",
    )

    async with create_connected_server_and_client_session(mcp) as session:
        for tool_name, args in calls:
            env = _parse_envelope(await session.call_tool(tool_name, args))
            assert env.provider_mode == ProviderMode.UNCONFIGURED, tool_name
            assert env.error_code == "ADAPTER_UNCONFIGURED", tool_name
            assert env.error is not None, tool_name
            assert env.data == {}, tool_name
            assert env.tainted is True, tool_name
            serialized = env.model_dump_json()
            for marker in forbidden_markers:
                assert marker not in serialized, f"{tool_name} leaked fake marker {marker!r} in live mode"


@pytest.mark.asyncio
async def test_capabilities_never_leak_secret_values(monkeypatch: pytest.MonkeyPatch) -> None:
    secret_shodan = "SHODAN_SECRET_DO_NOT_LEAK_998877"
    secret_cid = "CENSYS_ID_DO_NOT_LEAK_112233"
    secret_csec = "CENSYS_SECRET_DO_NOT_LEAK_445566"
    monkeypatch.setenv("SHODAN_API_KEY", secret_shodan)
    monkeypatch.setenv("CENSYS_API_ID", secret_cid)
    monkeypatch.setenv("CENSYS_API_SECRET", secret_csec)
    monkeypatch.setenv("EXECUTION_MODE", "live")

    async with create_connected_server_and_client_session(mcp) as session:
        caps_env = _parse_envelope(await session.call_tool("govt_list_adapter_capabilities", {}))
        serialized = caps_env.model_dump_json()
        for secret in (secret_shodan, secret_cid, secret_csec):
            assert secret not in serialized

        by_name = {item["name"]: item for item in caps_env.data["adapters"]}
        assert by_name["shodan_censys"]["provider_mode"] == "live"
        assert by_name["shodan_censys"]["configured_keys_present"] == [
            "SHODAN_API_KEY",
            "CENSYS_API_ID",
            "CENSYS_API_SECRET",
        ]
        assert by_name["bank_upi_mule"]["provider_mode"] == "unconfigured"


@pytest.mark.asyncio
async def test_invalid_inputs_return_structured_error_envelopes() -> None:
    async with create_connected_server_and_client_session(mcp) as session:
        bad_ip = _parse_envelope(
            await session.call_tool("govt_shodan_censys_host_lookup", {"ip": "not-an-ip"})
        )
        assert bad_ip.error_code == "INVALID_INPUT"
        assert bad_ip.data == {}

        bad_fav = _parse_envelope(
            await session.call_tool("govt_shodan_favicon_pivot", {"favicon_mmh3": "abc"})
        )
        assert bad_fav.error_code == "INVALID_INPUT"

        bad_mode = _parse_envelope(
            await session.call_tool(
                "govt_bank_upi_mule_trace",
                {"identifier": "x@okfake", "id_type": "upi_id", "execution_mode": "unsafe"},
            )
        )
        assert bad_mode.error_code == "INVALID_EXECUTION_MODE"

        bad_pdns = _parse_envelope(
            await session.call_tool(
                "govt_passive_dns_history",
                {"indicator": "echallan-demo.invalid", "indicator_type": "url"},
            )
        )
        assert bad_pdns.error_code == "INVALID_INPUT"


def test_registry_loads_example_yaml_and_rejects_disallowed_modules(tmp_path: Path) -> None:
    example_yaml = Path("mcp_servers/mcp_govt_adapters/adapters.yaml.example")
    reg_example = AdapterRegistry(config_path=example_yaml)
    assert reg_example.resolve("bank_upi_mule", ExecutionMode.LIVE) is None
    assert reg_example.resolve("shodan_censys", ExecutionMode.LIVE) is None  # no keys set

    # Rejects arbitrary module paths & unsafe YAML tags
    ok_os, reason_os = validate_module_path("os.system")
    assert ok_os is False and reason_os is not None
    ok_evil, _ = validate_module_path("evil.module.Backdoor")
    assert ok_evil is False
    ok_good, reason_good = validate_module_path(
        "mcp_servers.mcp_govt_adapters.live_stubs.shodan_censys_live"
    )
    assert ok_good is True and reason_good is None

    evil_yaml = tmp_path / "evil.yaml"
    evil_yaml.write_text(
        """
adapters:
  bank_upi_mule:
    interface: BankUPIMuleAdapter
    module: os.system
    class: system
    enabled: true
  telecom_cdr:
    interface: TelecomCDRAdapter
    module: evil.module
    class: FakeAdapter
    enabled: true
  i4c_registry:
    interface: WrongInterface
    module: mcp_servers.mcp_govt_adapters.live_stubs.custom_agency_template
    class: CustomAgencyI4CRegistryAdapter
    enabled: true
  unknown_slot:
    interface: ShodanCensysAdapter
    module: mcp_servers.mcp_govt_adapters.live_stubs.shodan_censys_live
    class: ShodanCensysLiveAdapter
    enabled: true
""",
        encoding="utf-8",
    )
    reg_evil = AdapterRegistry(config_path=evil_yaml)
    assert "evil.module" not in sys.modules
    assert reg_evil.resolve("bank_upi_mule", ExecutionMode.LIVE) is None
    assert reg_evil.resolve("telecom_cdr", ExecutionMode.LIVE) is None
    assert reg_evil.resolve("i4c_registry", ExecutionMode.LIVE) is None
    assert len(reg_evil.warnings) >= 4
    assert any("os.system" in w for w in reg_evil.warnings)
    assert any("evil.module" in w for w in reg_evil.warnings)
    assert any("WrongInterface" in w for w in reg_evil.warnings)
    assert any("unknown_slot" in w for w in reg_evil.warnings)

    # yaml.safe_load blocks !!python/object/apply execution tags
    tag_yaml = tmp_path / "tag.yaml"
    tag_yaml.write_text(
        'adapters: !!python/object/apply:os.system ["echo SHOULD_NOT_RUN"]\n',
        encoding="utf-8",
    )
    reg_tag = AdapterRegistry(config_path=tag_yaml)
    assert any("Invalid YAML" in w for w in reg_tag.warnings)

    # Oversized config file is rejected safely
    big_yaml = tmp_path / "big.yaml"
    big_yaml.write_text("# " + ("a" * (MAX_CONFIG_BYTES + 10)), encoding="utf-8")
    reg_big = AdapterRegistry(config_path=big_yaml)
    assert any("exceeds max size" in w for w in reg_big.warnings)


@pytest.mark.asyncio
async def test_shodan_censys_live_stub_offline_with_mock_transport() -> None:
    shodan_key = "SHODAN_LIVE_TEST_KEY_ABCDEF123456"
    seen_requests: list[tuple[str, str]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append((request.method, str(request.url)))
        if request.url.host == "api.shodan.io" and request.url.path == "/shodan/host/203.0.113.42":
            assert request.url.params["key"] == shodan_key
            return httpx.Response(
                200,
                json={
                    "ports": [80, 443],
                    "hostnames": ["echallan-demo.invalid"],
                    "vulns": ["CVE-2026-0001"],
                    "org": "Example Hosting",
                    "asn": "AS64496",
                    "data": [
                        {
                            "port": 443,
                            "product": "nginx",
                            "data": "HTTP/1.1 200 OK token=bot990000101:DEMO_FAKE_TOKEN_NOT_REAL_0001",
                            "ssl": {"cert": {"fingerprint": {"sha256": "aa" * 32}}},
                        }
                    ],
                },
            )
        if request.url.host == "api.shodan.io" and request.url.path == "/shodan/host/search":
            assert request.url.params["query"] == "http.favicon.hash:1465214680"
            return httpx.Response(
                200,
                json={
                    "matches": [
                        {
                            "ip_str": "203.0.113.42",
                            "port": 443,
                            "hostnames": ["echallan-demo.invalid"],
                            "ssl": {"cert": {"fingerprint": {"sha256": "bb" * 32}}},
                            "timestamp": "2026-12-01T00:00:00",
                        }
                    ]
                },
            )
        if request.url.host == "search.censys.io" and request.url.path == "/api/v2/hosts/203.0.113.42":
            assert request.headers.get("authorization", "").startswith("Basic ")
            return httpx.Response(
                200,
                json={
                    "result": {
                        "services": [
                            {
                                "port": 8090,
                                "service_name": "HTTP",
                                "banner": "200 OK",
                                "tls": {"certificates": {"leaf_data": {"fingerprint": "cc" * 32}}},
                            }
                        ],
                        "dns": {"names": ["kseb-kyc-demo.invalid"]},
                        "autonomous_system": {"asn": 64496, "name": "Censys Demo AS"},
                    }
                },
            )
        return httpx.Response(401, json={"error": "unauthorized"})

    transport = httpx.MockTransport(_handler)
    shodan_adapter = ShodanCensysLiveAdapter(shodan_api_key=shodan_key, transport=transport)
    assert shodan_key not in repr(shodan_adapter)
    assert shodan_adapter.configured_keys_present() == ["SHODAN_API_KEY"]

    host_data, host_mode = await shodan_adapter.host_lookup("203.0.113.42")
    assert host_mode == ProviderMode.LIVE
    assert host_data["open_ports"] == [80, 443]
    assert host_data["services"][0]["ssl_sha256"] == "aa" * 32
    assert "DEMO_FAKE_TOKEN_NOT_REAL_0001" not in host_data["services"][0]["banner_sanitized"]

    fav_data, fav_mode = await shodan_adapter.favicon_pivot("1465214680", max_results=5)
    assert fav_mode == ProviderMode.LIVE
    assert fav_data["matching_hosts"][0]["domain"] == "echallan-demo.invalid"

    # Censys fallback works for host_lookup, fails closed for favicon_pivot
    censys_adapter = ShodanCensysLiveAdapter(
        shodan_api_key="",
        censys_api_id="cid_test_123",
        censys_api_secret="csec_test_456",
        transport=transport,
    )
    assert "csec_test_456" not in repr(censys_adapter)
    c_data, c_mode = await censys_adapter.host_lookup("203.0.113.42")
    assert c_mode == ProviderMode.LIVE
    assert c_data["open_ports"] == [8090]
    assert c_data["asn"] == "AS64496"
    with pytest.raises(AdapterUnconfiguredError):
        await censys_adapter.favicon_pivot("1465214680")

    # HTTP 401 never leaks secret key value
    with pytest.raises(AdapterError) as exc_info:
        await shodan_adapter.host_lookup("198.51.100.99")
    assert shodan_key not in str(exc_info.value)


@pytest.mark.asyncio
async def test_custom_agency_templates_conform_and_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bank = CustomAgencyBankUPIMuleAdapter()
    telecom = CustomAgencyTelecomCDRAdapter()
    i4c = CustomAgencyI4CRegistryAdapter()
    assert isinstance(bank, BankUPIMuleAdapter)
    assert isinstance(telecom, TelecomCDRAdapter)
    assert isinstance(i4c, I4CRegistryAdapter)

    with pytest.raises(AdapterUnconfiguredError):
        await bank.trace_mule_trail("demo.utility.pay@okfake", "upi_id")

    monkeypatch.setenv("AGENCY_BANK_UPI_BASE_URL", "https://agency.example.invalid")
    monkeypatch.setenv("AGENCY_BANK_UPI_API_TOKEN", "AGENCY_TOKEN_SECRET_XYZ")
    transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200,
            json={
                "account_holder_redacted": "A*** B***",
                "ifsc": "SBIN0001234",
                "bank_name": "Example Nodal Bank",
                "branch_city": "Kochi",
                "transfers": [],
            },
        )
    )
    configured_bank = CustomAgencyBankUPIMuleAdapter(transport=transport)
    data, mode = await configured_bank.trace_mule_trail("test@upi", "upi_id")
    assert mode == ProviderMode.LIVE
    assert data["kyc_status"] == "requires_sec_94_bnss"


@pytest.mark.asyncio
async def test_mock_provider_degrades_defensively_when_dataset_missing() -> None:
    with patch(
        "mcp_servers.mcp_govt_adapters.mock_providers.load_demo_dataset",
        side_effect=FileNotFoundError("missing fixture"),
    ):
        adapter = MockBankUPIMuleAdapter()
    data, mode = await adapter.trace_mule_trail("demo.utility.pay@okfake", "upi_id")
    assert mode == ProviderMode.MOCK
    assert data["kyc_status"] == "requires_sec_94_bnss"
    assert data["transfers"] == []


def test_dockerfile_hardening_invariants() -> None:
    dockerfile = Path("mcp_servers/mcp_govt_adapters/Dockerfile")
    text = dockerfile.read_text(encoding="utf-8")
    assert "FROM python:3.12-slim" in text
    assert '".[mcp,security]"' in text
    assert "PYTHONPATH=/app/backend:/app" in text
    assert "USER 65534:65534" in text
    assert "EXPOSE 8104" in text
    assert "COPY backend/adhiksha /app/backend/adhiksha" in text
    assert "COPY mcp_servers/common /app/mcp_servers/common" in text
    assert "COPY mcp_servers/mcp_govt_adapters /app/mcp_servers/mcp_govt_adapters" in text
    assert "COPY demo_fixtures/mock_intel /app/demo_fixtures/mock_intel" in text
