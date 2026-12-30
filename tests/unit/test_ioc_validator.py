"""Unit tests for IOC validation, normalization, ID hashing, and extraction."""

from __future__ import annotations

import hashlib

from adhiksha.schemas.enums import ExecutionMode, IOCType
from adhiksha.security.ioc_validator import (
    compute_ioc_id,
    extract_iocs_from_text,
    validate_ioc,
)


def test_compute_ioc_id_matches_canonical_sha256_prefix() -> None:
    expected = hashlib.sha256(b"upi_id:demo.task.mule@okfake").hexdigest()[:16]
    assert compute_ioc_id(IOCType.UPI_ID, "demo.task.mule@okfake") == expected


def test_utr_upi_phone_and_bank_account_validation() -> None:
    utr = validate_ioc(IOCType.UTR_NUMBER, "4363 0000-1234")
    assert utr is not None and utr.normalized_value == "436300001234"
    assert validate_ioc(IOCType.UTR_NUMBER, "000000000000") is None
    assert validate_ioc(IOCType.UTR_NUMBER, "111111111111") is None
    assert validate_ioc(IOCType.UTR_NUMBER, "12345") is None

    upi = validate_ioc(IOCType.UPI_ID, "Demo.Task.Mule@okfake")
    assert upi is not None and upi.normalized_value == "demo.task.mule@okfake"
    assert validate_ioc(IOCType.UPI_ID, "alice@com") is None
    assert validate_ioc(IOCType.UPI_ID, "alice@example.com") is None
    assert validate_ioc(IOCType.UPI_ID, "alice@in") is None

    p1 = validate_ioc(IOCType.PHONE, "+91-9000000101")
    p2 = validate_ioc(IOCType.PHONE, "9000000101")
    assert p1 is not None and p1.normalized_value == "+919000000101"
    assert p2 is not None and p2.normalized_value == "+919000000101"
    assert p1.ioc_id == p2.ioc_id

    bank = validate_ioc(IOCType.BANK_ACCOUNT, "demo0000101:acct_hash_agg_01")
    assert bank is not None and bank.normalized_value == "DEMO0000101:ACCT_HASH_AGG_01"
    assert validate_ioc(IOCType.BANK_ACCOUNT, "BADIFSC:12345") is None


def test_demo_vs_live_rules_for_trc20_domains_urls_and_firebase() -> None:
    demo_wallet = "TTestDemoWallet00000000000000001"
    assert validate_ioc(IOCType.CRYPTO_TRC20, demo_wallet, execution_mode=ExecutionMode.LIVE) is None
    w_demo = validate_ioc(IOCType.CRYPTO_TRC20, demo_wallet, execution_mode=ExecutionMode.DEMO)
    assert w_demo is not None
    assert "synthetic_demo_wallet" in w_demo.tags

    valid_live_trc20 = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
    assert validate_ioc(IOCType.CRYPTO_TRC20, valid_live_trc20, execution_mode=ExecutionMode.LIVE) is not None

    assert validate_ioc(IOCType.DOMAIN, "echallan-demo.invalid", execution_mode=ExecutionMode.LIVE) is None
    dom_demo = validate_ioc(IOCType.DOMAIN, "echallan-demo.invalid", execution_mode=ExecutionMode.DEMO)
    assert dom_demo is not None and "synthetic_demo" in dom_demo.tags
    assert validate_ioc(IOCType.DOMAIN, "demo-phish", execution_mode=ExecutionMode.LIVE) is None
    assert validate_ioc(IOCType.DOMAIN, "demo-phish", execution_mode=ExecutionMode.DEMO) is not None

    fb_url = "https://adhiksha-demo-scam01-default-rtdb.invalid"
    assert validate_ioc(IOCType.FIREBASE_DB, fb_url, execution_mode=ExecutionMode.LIVE) is None
    fb_demo = validate_ioc(IOCType.FIREBASE_DB, fb_url, execution_mode=ExecutionMode.DEMO)
    assert fb_demo is not None and fb_demo.normalized_value == "adhiksha-demo-scam01-default-rtdb.invalid"


def test_telegram_token_never_stored_raw_and_remaining_types_validate() -> None:
    raw_token = "bot990000101:DEMO_FAKE_TOKEN_NOT_REAL_0001"
    tg = validate_ioc(IOCType.TELEGRAM_BOT_HASH, raw_token)
    assert tg is not None
    assert "DEMO_FAKE_TOKEN_NOT_REAL_0001" not in tg.normalized_value
    assert "DEMO_FAKE_TOKEN_NOT_REAL_0001" not in tg.display_value
    assert tg.normalized_value == "02a69a312e6912c43f1b1b3d5ae30d67cac6938a4598a3de237c7048c3385b9c"
    assert tg.display_value.startswith("bot9900***:")

    assert validate_ioc(IOCType.TELEGRAM_CHAT_ID, "-1009900001") is not None
    assert validate_ioc(IOCType.ANALYTICS_ID, "g-demotrack01") is not None
    assert validate_ioc(IOCType.FAVICON_MMH3, "1465214680") is not None
    assert validate_ioc(IOCType.FAVICON_MMH3, "9999999999999") is None
    assert validate_ioc(IOCType.APK_SHA256, "A" * 64) is not None
    assert validate_ioc(IOCType.APK_SHA256, "not-a-hash") is None
    assert validate_ioc(IOCType.CRYPTO_BTC, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4") is not None
    assert validate_ioc(IOCType.CRYPTO_ETH, "0x" + "Ab" * 20) is not None
    assert validate_ioc(IOCType.IP, "203.0.113.42") is not None
    assert validate_ioc(IOCType.EMAIL, "abuse@example.com") is not None
    assert validate_ioc(IOCType.ALIAS, "demo_builder_ravi") is not None
    assert (
        validate_ioc(
            IOCType.DEV_BUILD_PATH,
            r"C:\Users\demo_builder_ravi\AndroidStudioProjects\UtilityKycV3\app\build",
        )
        is not None
    )


def test_extract_iocs_from_mixed_demo_text_masks_telegram_and_avoids_email_upi_collision() -> None:
    sample = (
        "UPI demo.task.mule@okfake UTR 436300001234 Phone +91-9000000101 "
        "URL http://demo-phish:8090/echallan-pay Email abuse@example.com "
        "FB https://adhiksha-demo-scam01-default-rtdb.invalid "
        "TG bot990000101:DEMO_FAKE_TOKEN_NOT_REAL_0001 chat_id=-1009900001 "
        "GA G-DEMOTRACK01 Wallet TTestDemoWallet00000000000000001 "
        "Bank DEMO0000101:ACCT_HASH_AGG_01"
    )
    records = extract_iocs_from_text(
        sample,
        source_tool_call_id="tc_test",
        discovered_by_agent="unit_test",
        execution_mode=ExecutionMode.DEMO,
    )
    by_type: dict[IOCType, list[str]] = {}
    for rec in records:
        by_type.setdefault(rec.ioc_type, []).append(rec.normalized_value)
        assert "DEMO_FAKE_TOKEN_NOT_REAL_0001" not in rec.normalized_value
        assert "DEMO_FAKE_TOKEN_NOT_REAL_0001" not in rec.display_value

    assert by_type[IOCType.UPI_ID] == ["demo.task.mule@okfake"]
    assert by_type[IOCType.EMAIL] == ["abuse@example.com"]
    assert by_type[IOCType.UTR_NUMBER] == ["436300001234"]
    assert by_type[IOCType.PHONE] == ["+919000000101"]
    assert "http://demo-phish:8090/echallan-pay" in by_type[IOCType.URL]
    assert "adhiksha-demo-scam01-default-rtdb.invalid" in by_type[IOCType.FIREBASE_DB]
    assert "02a69a312e6912c43f1b1b3d5ae30d67cac6938a4598a3de237c7048c3385b9c" in by_type[IOCType.TELEGRAM_BOT_HASH]
    assert "-1009900001" in by_type[IOCType.TELEGRAM_CHAT_ID]
    assert "G-DEMOTRACK01" in by_type[IOCType.ANALYTICS_ID]
    assert "TTestDemoWallet00000000000000001" in by_type[IOCType.CRYPTO_TRC20]
    assert "DEMO0000101:ACCT_HASH_AGG_01" in by_type[IOCType.BANK_ACCOUNT]
