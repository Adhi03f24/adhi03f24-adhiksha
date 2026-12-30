"""Unit tests for YARA engine rules, ZIP decompression scanning, and ToolEnvelope helpers."""

from __future__ import annotations

import time
from pathlib import Path

from mcp_servers.common.envelope import (
    ToolEnvelope,
    build_envelope,
    canonical_output_sha256,
    error_envelope,
    load_demo_dataset,
)
from mcp_servers.common.yara_engine import (
    compute_structural_fingerprint,
    scan_text,
    scan_zip_entries,
)

from adhiksha.schemas.enums import ProviderMode

DEMO_APK = Path("demo_fixtures/generated/kseb_bill_kyc_demo.apk")
ECHALLAN_HTML = Path("demo_fixtures/demo_phish_server/static/echallan.html")
KSEB_HTML = Path("demo_fixtures/demo_phish_server/static/kseb.html")


def test_yara_matches_demo_apk_via_decompressed_zip_entries_and_redacts_secrets() -> None:
    matches = scan_zip_entries(DEMO_APK)
    rule_names = {m["rule"] for m in matches}

    assert "android_sms_accessibility_stealer" in rule_names
    assert "android_embedded_c2_indicators" in rule_names
    for m in matches:
        for matched_str in m["matched_strings_redacted"]:
            assert len(matched_str) <= 120
            assert "DEMO_FAKE_TOKEN_NOT_REAL_0001" not in matched_str


def test_yara_matches_phishing_html_and_atob_js_obfuscation() -> None:
    echallan_matches = scan_text(ECHALLAN_HTML.read_text(encoding="utf-8"))
    echallan_rules = {m["rule"] for m in echallan_matches}
    assert "indian_utility_challan_phish_kit" in echallan_rules
    assert "js_obfuscation_primitives" in echallan_rules

    kseb_matches = scan_text(KSEB_HTML.read_text(encoding="utf-8"))
    kseb_rules = {m["rule"] for m in kseb_matches}
    assert "indian_utility_challan_phish_kit" in kseb_rules

    assert scan_text("just a normal greeting with no malware markers") == []


def test_structural_fingerprint_is_order_and_duplicate_independent() -> None:
    a = compute_structural_fingerprint(["READ_SMS", "INTERNET", "READ_SMS", "  "])
    b = compute_structural_fingerprint(["INTERNET", "READ_SMS"])
    assert a == b
    assert len(a) == 64


def test_tool_envelope_scrubs_secrets_hashes_canonically_and_loads_demo_dataset() -> None:
    started = time.monotonic()
    env = build_envelope(
        tool_name="unit_test_tool",
        data={
            "note": "bot990000101:DEMO_FAKE_TOKEN_NOT_REAL_0001",
            "api_key": "abcdefghijklmnop",
        },
        provider_mode=ProviderMode.DEMO_FIXTURE,
        tainted=True,
        started_at=started,
        warnings=["leak bot990000101:DEMO_FAKE_TOKEN_NOT_REAL_0001"],
    )
    assert isinstance(env, ToolEnvelope)
    assert env.tool_call_id.startswith("tc_")
    assert env.raw_output_sha256 == canonical_output_sha256(env.data)
    assert "DEMO_FAKE_TOKEN_NOT_REAL_0001" not in str(env.data)
    assert "abcdefghijklmnop" not in str(env.data)
    assert "DEMO_FAKE_TOKEN_NOT_REAL_0001" not in env.warnings[0]

    err = error_envelope(
        tool_name="unit_test_tool",
        error_code="SSRF_BLOCKED",
        message="blocked http://127.0.0.1:22/",
        provider_mode=ProviderMode.LIVE,
        started_at=started,
    )
    assert err.error_code == "SSRF_BLOCKED"
    assert err.error is not None

    ds1 = load_demo_dataset()
    ds1["mutated"] = True
    ds2 = load_demo_dataset()
    assert "mutated" not in ds2
    assert "rdap_whois" in ds2
