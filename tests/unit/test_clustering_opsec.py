"""Unit tests for 3-case syndicate clustering, CDN/supernode exclusion, and 4-factor OPSEC scoring."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

from adhiksha.db.database import AppDatabase
from adhiksha.graph.clustering import is_supernode, run_syndicate_clustering
from adhiksha.graph.entity_resolution import (
    make_case_node,
    make_edge,
    resolve_case_entities,
)
from adhiksha.graph.opsec_scorer import score_weakest_opsec_links
from adhiksha.graph.sqlite_networkx_store import SQLiteNetworkXGraphStore
from adhiksha.schemas.analysis import APKAnalysisResult, OSINTPivotResult, WebAnalysisResult
from adhiksha.schemas.artifacts import IOCRecord
from adhiksha.schemas.enums import (
    ConfidenceLevel,
    CrimeCategory,
    EdgeLabel,
    ExecutionMode,
    IOCType,
    NodeLabel,
    ProviderMode,
)
from adhiksha.schemas.graph import GraphNode
from adhiksha.security.ioc_validator import compute_ioc_id
from adhiksha.security.secret_redactor import mask_telegram_token

FIXTURES_ROOT = Path(__file__).resolve().parents[2] / "demo_fixtures"


def _make_ioc(
    ioc_type: IOCType,
    value: str,
    tc: str,
    *,
    display: str | None = None,
    conf: ConfidenceLevel = ConfidenceLevel.CONFIRMED,
    metadata: dict[str, object] | None = None,
) -> IOCRecord:
    return IOCRecord(
        ioc_id=compute_ioc_id(ioc_type, value),
        ioc_type=ioc_type,
        normalized_value=value,
        display_value=display or value,
        raw_value_hash="0" * 64,
        source_tool_call_id=tc,
        discovered_by_agent="test_ingest",
        confidence=conf,
        provider_mode=ProviderMode.DEMO_FIXTURE,
        first_seen_utc=dt.datetime(2026, 12, 29, 0, 0, 0, tzinfo=dt.UTC),
        metadata=dict(metadata or {}),
    )


def _ingest_three_demo_cases_with_decoy(store: SQLiteNetworkXGraphStore) -> None:
    dataset = json.loads((FIXTURES_ROOT / "mock_intel" / "syndicate_demo_dataset.json").read_text())
    masked_tg, tg_hash = mask_telegram_token("bot990000101:DEMO_FAKE_TOKEN_NOT_REAL_0001")
    shared_fb = "https://adhiksha-demo-scam01-default-rtdb.invalid"
    shared_cert = "2ed899859279a093162d0c5e0ca5456a7cf3612491ebc8bc54f590f2c2e5cd02"
    debug_cert = "d" * 64
    cf_ip = "104.21.1.1"

    # DEMO-2026-001: Fake KSEB Utility APK
    n1, e1 = resolve_case_entities(
        case_id="DEMO-2026-001",
        crime_category=CrimeCategory.FAKE_GOVT_UTILITY_APK,
        status="completed",
        created_at_utc="2026-12-29T00:01:00Z",
        execution_mode=ExecutionMode.DEMO,
        iocs=[
            _make_ioc(IOCType.UPI_ID, "demo.utility.pay@okfake", "tc_001_intake"),
            _make_ioc(IOCType.IP, cf_ip, "tc_001_dns", metadata={"as_org": "Cloudflare, Inc.", "is_cloud_or_cdn": True}),
            _make_ioc(
                IOCType.SIGNING_CERT_SHA256,
                debug_cert,
                "tc_001_cert_dbg",
                metadata={"issuer": "CN=Android Debug", "is_debug_cert": True},
            ),
        ],
        apk_results=[
            APKAnalysisResult(
                artifact_id="art_001",
                sha256="443405b5dca85d45ad67971a0acc25243bcb1c69b8d4082a767e98735bbc61a5",
                package_name="com.demolab.utilitykyc.fake",
                decompiler_used="demo_synthetic",
                risk_score=92,
                signing_cert_sha256=shared_cert,
                signing_cert_issuer="CN=DemoLabBuild",
                signing_cert_subject="CN=DemoLabBuild",
                hardcoded_urls=["http://127.0.0.1:8090/kseb-kyc"],
                firebase_urls=[shared_fb],
                telegram_bots_masked=[{"masked": masked_tg, "token_sha256": tg_hash, "chat_ids": ["-1009900001"]}],
                developer_build_paths=[r"C:\Users\demo_builder_ravi\AndroidStudioProjects\UtilityKycV3\app\build"],
                tool_call_ids=["tc_001_apk"],
            )
        ],
        osint_results=[
            OSINTPivotResult(
                pivot_id="piv_001_bank",
                pivot_depth=1,
                query_ioc_id="upi_001",
                query_ioc_value="demo.utility.pay@okfake",
                adapter_name="BankUPIMuleAdapter",
                tool_name="govt_bank_upi_mule_trace",
                provider_mode=ProviderMode.MOCK,
                tool_call_id="tc_001_bank",
                summary="Layer-1 mule transfers to Layer-2 aggregator bank account",
                infra_edges=[
                    {
                        "edge_type": "TRANSFERS_TO",
                        "source_type": "upi_id",
                        "source_value": "demo.utility.pay@okfake",
                        "target_type": "bank_account",
                        "target_value": "DEMO0000101:ACCT_HASH_AGG_01",
                        "target_metadata": {
                            "bank_name": dataset["bank_upi_mule"]["demo.utility.pay@okfake"]["bank_name"],
                            "branch_city": dataset["bank_upi_mule"]["demo.utility.pay@okfake"]["branch_city"],
                            "mule_layer": 2,
                        },
                        "confidence": "confirmed",
                        "properties": {"amount_inr": 48500, "layer": 2, "txn_count": 3},
                    }
                ],
                raw_evidence_sha256="1" * 64,
                duration_ms=25,
            )
        ],
    )
    store.upsert_many(n1, e1)

    # DEMO-2026-002: Fake Traffic e-Challan URL
    n2, e2 = resolve_case_entities(
        case_id="DEMO-2026-002",
        crime_category=CrimeCategory.PHISHING_PORTAL,
        status="completed",
        created_at_utc="2026-12-29T00:02:00Z",
        execution_mode=ExecutionMode.DEMO,
        iocs=[
            _make_ioc(IOCType.DOMAIN, "echallan-demo.invalid", "tc_002_intake"),
            _make_ioc(IOCType.FIREBASE_DB, shared_fb, "tc_002_js"),
            _make_ioc(IOCType.TELEGRAM_BOT_HASH, tg_hash, "tc_002_js", display=masked_tg),
            _make_ioc(IOCType.IP, cf_ip, "tc_002_dns", metadata={"as_org": "Cloudflare, Inc.", "is_cloud_or_cdn": True}),
        ],
        web_results=[
            WebAnalysisResult(
                seed_url="http://127.0.0.1:8090/echallan-pay",
                final_url="http://127.0.0.1:8090/echallan-pay",
                http_status=200,
                page_title_sanitized="e-Challan Demo",
                favicon_mmh3="-1465214680",
                tracker_ids=["G-DEMOTRACK01"],
                tool_call_ids=["tc_002_web"],
            )
        ],
        osint_results=[
            OSINTPivotResult(
                pivot_id="piv_002_dns",
                pivot_depth=1,
                query_ioc_id="dom_002",
                query_ioc_value="echallan-demo.invalid",
                adapter_name="dns",
                tool_name="osint_dns_and_subdomain_enum",
                provider_mode=ProviderMode.DEMO_FIXTURE,
                tool_call_id="tc_002_dns",
                summary="Resolves to RFC 5737 origin",
                infra_edges=[
                    {
                        "edge_type": "HOSTED_ON",
                        "source_type": "domain",
                        "source_value": "echallan-demo.invalid",
                        "target_type": "ip",
                        "target_value": "203.0.113.42",
                        "target_metadata": dataset["ip_geo_asn"]["203.0.113.42"],
                        "confidence": "high",
                    }
                ],
                raw_evidence_sha256="2" * 64,
                duration_ms=15,
            )
        ],
    )
    store.upsert_many(n2, e2)

    # DEMO-2026-003: Fake Task Scam Receipt (UPI + UTR + Phone + TRC-20)
    n3, e3 = resolve_case_entities(
        case_id="DEMO-2026-003",
        crime_category=CrimeCategory.INVESTMENT_TASK_SCAM,
        status="completed",
        created_at_utc="2026-12-29T00:03:00Z",
        execution_mode=ExecutionMode.DEMO,
        iocs=[
            _make_ioc(IOCType.PHONE, "+91-9000000101", "tc_003_ocr"),
            _make_ioc(IOCType.UPI_ID, "demo.task.mule@okfake", "tc_003_ocr"),
            _make_ioc(IOCType.UTR_NUMBER, "436300001234", "tc_003_ocr"),
            _make_ioc(
                IOCType.CRYPTO_TRC20,
                "TTestDemoWallet00000000000000001",
                "tc_003_intake",
                metadata={"exchange_tag": "DemoVASP Exchange"},
            ),
        ],
        osint_results=[
            OSINTPivotResult(
                pivot_id="piv_003_bank",
                pivot_depth=1,
                query_ioc_id="upi_003",
                query_ioc_value="demo.task.mule@okfake",
                adapter_name="BankUPIMuleAdapter",
                tool_name="govt_bank_upi_mule_trace",
                provider_mode=ProviderMode.MOCK,
                tool_call_id="tc_003_bank",
                summary="Task scam UPI transfers to shared aggregator bank account",
                infra_edges=[
                    {
                        "edge_type": "TRANSFERS_TO",
                        "source_type": "upi_id",
                        "source_value": "demo.task.mule@okfake",
                        "target_type": "bank_account",
                        "target_value": "DEMO0000101:ACCT_HASH_AGG_01",
                        "target_metadata": {
                            "bank_name": dataset["bank_upi_mule"]["demo.task.mule@okfake"]["bank_name"],
                            "branch_city": dataset["bank_upi_mule"]["demo.task.mule@okfake"]["branch_city"],
                            "mule_layer": 2,
                        },
                        "confidence": "confirmed",
                        "properties": {"amount_inr": 12500, "layer": 2, "txn_count": 1},
                    },
                    {
                        "edge_type": "TRANSFERS_TO",
                        "source_type": "bank_account",
                        "source_value": "DEMO0000101:ACCT_HASH_AGG_01",
                        "target_type": "crypto_trc20",
                        "target_value": "TTestDemoWallet00000000000000001",
                        "confidence": "high",
                        "properties": {"amount_inr": 61000, "layer": 3},
                    },
                ],
                raw_evidence_sha256="3" * 64,
                duration_ms=20,
            )
        ],
    )
    store.upsert_many(n3, e3)

    # Unrelated decoy sharing ONLY Cloudflare CDN IP + Android Debug cert + loopback URL.
    nd, ed = resolve_case_entities(
        case_id="CASE-BENIGN-999",
        crime_category=CrimeCategory.UNKNOWN,
        status="completed",
        created_at_utc="2026-12-29T00:04:00Z",
        execution_mode=ExecutionMode.LIVE,
        iocs=[
            _make_ioc(IOCType.IP, cf_ip, "tc_999_dns", metadata={"as_org": "Cloudflare, Inc.", "is_cloud_or_cdn": True}),
            _make_ioc(
                IOCType.SIGNING_CERT_SHA256,
                debug_cert,
                "tc_999_cert",
                metadata={"issuer": "CN=Android Debug", "is_debug_cert": True},
            ),
            _make_ioc(IOCType.URL, "http://127.0.0.1:8090/unrelated", "tc_999_url"),
        ],
    )
    store.upsert_many(nd, ed)


def test_three_case_demo_clusters_into_syndicate_demo_01_excluding_cdn_supernodes(
    temp_app_db: AppDatabase,
) -> None:
    store = SQLiteNetworkXGraphStore(temp_app_db)
    _ingest_three_demo_cases_with_decoy(store)

    summary = run_syndicate_clustering(store, target_case_id="DEMO-2026-001")

    assert summary.backend_used == "sqlite_networkx"
    assert summary.primary_syndicate_id == "SYNDICATE-DEMO-01"
    assert summary.matched_cluster_ids == ["SYNDICATE-DEMO-01"]
    assert summary.linked_case_ids == ["DEMO-2026-001", "DEMO-2026-002", "DEMO-2026-003"]
    assert "CASE-BENIGN-999" not in summary.linked_case_ids

    # Supernodes MUST be excluded (CDN IP, generic debug cert, loopback host).
    assert "ip:104.21.1.1" in summary.excluded_supernodes
    assert f"scert:{'d' * 64}" in summary.excluded_supernodes
    assert "dom:127.0.0.1" in summary.excluded_supernodes

    cluster = store.get_cluster("SYNDICATE-DEMO-01")
    assert cluster is not None
    assert cluster.case_count == 3
    assert "bank:DEMO0000101:ACCT_HASH_AGG_01" in cluster.shared_node_ids
    assert "fb:adhiksha-demo-scam01" in cluster.shared_node_ids
    assert any(nid.startswith("tgbot:") for nid in cluster.shared_node_ids)

    # Confirm raw Telegram secret never leaked into graph nodes or clusters.
    nodes, _ = store.export_all()
    assert all("DEMO_FAKE_TOKEN_NOT_REAL_0001" not in n.model_dump_json() for n in nodes)


def test_weakest_opsec_link_deterministically_ranks_domestic_mule_account_first(
    temp_app_db: AppDatabase,
) -> None:
    store = SQLiteNetworkXGraphStore(temp_app_db)
    _ingest_three_demo_cases_with_decoy(store)

    s1 = run_syndicate_clustering(store, target_case_id="DEMO-2026-001")
    s2 = run_syndicate_clustering(store, target_case_id="DEMO-2026-003")

    assert s1.weakest_opsec_links
    assert [x.node_id for x in s1.weakest_opsec_links] == [x.node_id for x in s2.weakest_opsec_links]
    assert [x.opsec_score for x in s1.weakest_opsec_links] == [x.opsec_score for x in s2.weakest_opsec_links]

    top = s1.weakest_opsec_links[0]
    assert top.node_id == "bank:DEMO0000101:ACCT_HASH_AGG_01"
    assert top.node_type == "BankAccount"
    assert top.jurisdiction_tier == "indian_domestic"
    assert top.uniqueness_score == 100.0
    # Directly linked to DEMO-2026-001 & DEMO-2026-003 (BFS stops at Case boundaries).
    assert top.linked_case_count == 2
    # 0.40*100 (IN) + 0.30*100 (Bank) + 0.20*80 (40+20*2) + 0.10*100 (confirmed) = 96.0
    assert top.opsec_score == 96.0
    assert "tc_001_bank" in top.evidence_tool_call_ids
    assert "tc_003_bank" in top.evidence_tool_call_ids

    # Crypto wallet ranks well below domestic Indian bank/UPI/phone leads.
    crypto_entries = [x for x in s1.weakest_opsec_links if x.node_type == "CryptoWallet"]
    if crypto_entries:
        assert crypto_entries[0].opsec_score < top.opsec_score


def test_high_degree_supernode_excluded_beyond_threshold(temp_app_db: AppDatabase) -> None:
    store = SQLiteNetworkXGraphStore(temp_app_db)
    shared = GraphNode(
        node_id="dom:shared-tracker.example",
        label=NodeLabel.DOMAIN,
        display_label="shared-tracker.example",
        properties={"fqdn": "shared-tracker.example", "etld_plus_one": "shared-tracker.example"},
    )
    store.upsert_node(shared)
    for i in range(5):
        cid = f"CASE-DEG-{i:02d}"
        cnode = make_case_node(
            case_id=cid,
            crime_category=CrimeCategory.PHISHING_PORTAL,
            status="completed",
            created_at_utc="2026-12-29T00:00:00Z",
            execution_mode=ExecutionMode.LIVE,
        )
        store.upsert_node(cnode)
        store.upsert_edge(
            make_edge(
                cnode.node_id,
                NodeLabel.CASE,
                shared.node_id,
                NodeLabel.DOMAIN,
                EdgeLabel.CONTAINS_IOC,
                confidence=ConfidenceLevel.HIGH,
            )
        )

    summary = run_syndicate_clustering(store, max_shared_degree=3)
    assert "dom:shared-tracker.example" in summary.excluded_supernodes
    assert summary.matched_cluster_ids == []

    # Direct is_supernode helper check.
    assert is_supernode(shared, case_degree=4, max_shared_degree=3) == (True, "degree_gt_3")


def test_opsec_formula_exact_math() -> None:
    node = GraphNode(
        node_id="crypto:trc20:TTestAddr",
        label=NodeLabel.CRYPTO_WALLET,
        display_label="TTestAddr",
        properties={"chain": "trc20", "address": "TTestAddr"},
        case_ids=["C1"],
    )
    # J=35 (decentralized), U=45 (no exchange tag), C=min(100,40+20*1)=60, A=50 (default medium)
    # Expected = 0.40*35 + 0.30*45 + 0.20*60 + 0.10*50 = 14 + 13.5 + 12 + 5 = 44.5
    ranked = score_weakest_opsec_links([node], [])
    assert len(ranked) == 1
    assert ranked[0].opsec_score == 44.5
