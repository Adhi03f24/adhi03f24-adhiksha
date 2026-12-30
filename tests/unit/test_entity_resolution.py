"""Unit tests for canonical 15-node / 7-edge entity resolution and normalization."""

from __future__ import annotations

import pytest

from adhiksha.graph.entity_resolution import (
    NEO4J_CONSTRAINTS,
    NEO4J_INDEXES,
    is_excluded_favicon_mmh3,
    is_valid_edge_pair,
    make_case_node,
    make_edge,
    make_ioc_node,
    normalize_dev_path_alias,
    normalize_domain_and_etld1,
    normalize_ip_canonical,
    normalize_phone_e164,
)
from adhiksha.schemas.enums import (
    ConfidenceLevel,
    CrimeCategory,
    EdgeLabel,
    ExecutionMode,
    IOCType,
    NodeLabel,
    ProviderMode,
)
from adhiksha.security.secret_redactor import hash_secret


def test_all_fifteen_node_labels_canonical_ids() -> None:
    case = make_case_node(
        case_id="DEMO-2026-001",
        crime_category=CrimeCategory.FAKE_GOVT_UTILITY_APK,
        status="running",
        created_at_utc="2026-12-29T00:00:00Z",
        execution_mode=ExecutionMode.DEMO,
    )
    assert case.node_id == "case:DEMO-2026-001"
    assert case.label == NodeLabel.CASE

    apk = make_ioc_node(IOCType.APK_SHA256, "A" * 64, case_id="DEMO-2026-001")
    scert = make_ioc_node(IOCType.SIGNING_CERT_SHA256, "B" * 64, case_id="DEMO-2026-001", metadata={"issuer": "CN=DemoLabBuild"})
    url = make_ioc_node(IOCType.URL, "HTTPS://Pay.Example.COM:443/login#frag", case_id="DEMO-2026-001")
    dom = make_ioc_node(IOCType.DOMAIN, "pay.echallan-demo.invalid", case_id="DEMO-2026-001")
    ip = make_ioc_node(IOCType.IP, "::ffff:203.0.113.42", case_id="DEMO-2026-001")
    ssl = make_ioc_node(IOCType.SSL_CERT_SHA256, "C" * 64, case_id="DEMO-2026-001")
    fb = make_ioc_node(IOCType.FIREBASE_DB, "https://adhiksha-demo-scam01-default-rtdb.invalid", case_id="DEMO-2026-001")
    tg = make_ioc_node(IOCType.TELEGRAM_BOT_HASH, "bot990000101:DEMO_FAKE_TOKEN_NOT_REAL_0001", case_id="DEMO-2026-001")
    phone = make_ioc_node(IOCType.PHONE, "9000000101", case_id="DEMO-2026-001")
    upi = make_ioc_node(IOCType.UPI_ID, "Demo.Utility.Pay@OKFAKE", case_id="DEMO-2026-001")
    bank = make_ioc_node(IOCType.BANK_ACCOUNT, "demo0000101:acct_hash_agg_01", case_id="DEMO-2026-001")
    crypto = make_ioc_node(IOCType.CRYPTO_ETH, "0xAbCdEf0123456789AbCdEf0123456789AbCdEf01", case_id="DEMO-2026-001")
    alias = make_ioc_node(
        IOCType.DEV_BUILD_PATH,
        r"C:\Users\demo_builder_ravi\AndroidStudioProjects\UtilityKycV3\app\build",
        case_id="DEMO-2026-001",
    )

    assert apk is not None and apk.node_id == f"apk:{'a' * 64}"
    assert scert is not None and scert.node_id == f"scert:{'b' * 64}"
    assert url is not None and url.node_id.startswith("url:") and url.properties["normalized_url"] == "https://pay.example.com/login"
    assert dom is not None and dom.node_id == "dom:echallan-demo.invalid"
    assert ip is not None and ip.node_id == "ip:203.0.113.42"
    assert ssl is not None and ssl.node_id == f"ssl:{'c' * 64}"
    assert fb is not None and fb.node_id == "fb:adhiksha-demo-scam01"
    # Raw Telegram token MUST NEVER appear in canonical ID, label, or properties.
    expected_tg_hash = hash_secret("990000101:DEMO_FAKE_TOKEN_NOT_REAL_0001")
    assert tg is not None and tg.node_id == f"tgbot:{expected_tg_hash}"
    assert "DEMO_FAKE_TOKEN_NOT_REAL_0001" not in tg.model_dump_json()
    assert phone is not None and phone.node_id == "tel:+919000000101"
    assert upi is not None and upi.node_id == "upi:demo.utility.pay@okfake"
    assert bank is not None and bank.node_id == "bank:DEMO0000101:ACCT_HASH_AGG_01"
    assert crypto is not None and crypto.node_id == "crypto:eth:0xabcdef0123456789abcdef0123456789abcdef01"
    assert alias is not None and alias.node_id == "alias:dev_path:demo_builder_ravi"

    # Blank favicon excluded, UTR does not create a 16th node label.
    assert is_excluded_favicon_mmh3("0") is True
    assert make_ioc_node(IOCType.FAVICON_MMH3, "0", case_id="DEMO-2026-001") is None
    assert make_ioc_node(IOCType.UTR_NUMBER, "436300001234", case_id="DEMO-2026-001") is None


def test_normalization_helpers() -> None:
    assert normalize_phone_e164("09000000101") == ("+919000000101", "+91")
    assert normalize_phone_e164("+91-9000000101") == ("+919000000101", "+91")
    assert normalize_domain_and_etld1("sub.portal.example.co.in.") == ("sub.portal.example.co.in", "example.co.in")
    assert normalize_ip_canonical("::ffff:10.0.0.1") == ("10.0.0.1", 4)
    assert normalize_dev_path_alias("/home/ravi_dev/projects/scam") == "ravi_dev"


def test_edge_ontology_validation_all_seven_labels() -> None:
    assert is_valid_edge_pair(NodeLabel.CASE, EdgeLabel.CONTAINS_IOC, NodeLabel.APK)
    assert is_valid_edge_pair(NodeLabel.APK, EdgeLabel.SIGNED_BY, NodeLabel.SIGNING_CERT)
    assert is_valid_edge_pair(NodeLabel.APK, EdgeLabel.COMMUNICATES_WITH, NodeLabel.TELEGRAM_BOT)
    assert is_valid_edge_pair(NodeLabel.DOMAIN, EdgeLabel.HOSTED_ON, NodeLabel.IP)
    assert is_valid_edge_pair(NodeLabel.URL, EdgeLabel.SHARES_INFRA, NodeLabel.ALIAS)
    assert is_valid_edge_pair(NodeLabel.UPI_ID, EdgeLabel.TRANSFERS_TO, NodeLabel.BANK_ACCOUNT)
    assert is_valid_edge_pair(NodeLabel.CASE, EdgeLabel.LINKED_TO_CASE, NodeLabel.SYNDICATE_CLUSTER)

    with pytest.raises(ValueError, match="Invalid ontology edge"):
        make_edge(
            "upi:a@ok",
            NodeLabel.UPI_ID,
            "scert:" + "a" * 64,
            NodeLabel.SIGNING_CERT,
            EdgeLabel.SIGNED_BY,
            confidence=ConfidenceLevel.HIGH,
            provider_mode=ProviderMode.DEMO_FIXTURE,
        )


def test_neo4j_schema_covers_all_15_constraints_and_4_indexes() -> None:
    assert len(NEO4J_CONSTRAINTS) == 15
    for label in NodeLabel:
        assert any(f"uniq_{label.value}_id" in c for c in NEO4J_CONSTRAINTS)
    assert len(NEO4J_INDEXES) == 4
