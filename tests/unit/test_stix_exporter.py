"""Unit tests for pure-Python OASIS STIX 2.1 threat-intel exporter."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime

from adhiksha.reports.stix_exporter import export_stix_bundle
from adhiksha.schemas.enums import EdgeLabel, ExecutionMode, NodeLabel, ProviderMode
from adhiksha.schemas.graph import GraphEdge, GraphNode, SyndicateCluster
from adhiksha.security.secret_redactor import mask_telegram_token

_STIX_ID_RE = re.compile(r"^[a-z][a-z0-9-]*--[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def test_stix_bundle_schema_determinism_simulated_tag_and_no_raw_secrets() -> None:
    masked_tg, tg_hash = mask_telegram_token("bot990000101:DEMO_FAKE_TOKEN_NOT_REAL_0001")
    nodes = [
        GraphNode(
            node_id="case:DEMO-2026-001",
            label=NodeLabel.CASE,
            display_label="DEMO-2026-001",
            provider_mode=ProviderMode.DEMO_FIXTURE,
        ),
        GraphNode(
            node_id="apk:" + "a" * 64,
            label=NodeLabel.APK,
            display_label="com.demolab.utilitykyc.fake",
            properties={"sha256": "a" * 64, "package_name": "com.demolab.utilitykyc.fake"},
            provider_mode=ProviderMode.DEMO_FIXTURE,
        ),
        GraphNode(
            node_id=f"tgbot:{tg_hash}",
            label=NodeLabel.TELEGRAM_BOT,
            display_label=masked_tg,
            properties={"token_sha256": tg_hash, "masked_token": masked_tg},
            provider_mode=ProviderMode.DEMO_FIXTURE,
        ),
        GraphNode(
            node_id="bank:DEMO0000101:ACCT_HASH_AGG_01",
            label=NodeLabel.BANK_ACCOUNT,
            display_label="DEMO0000101:ACCT_HASH_AGG_01",
            properties={"account_key": "DEMO0000101:ACCT_HASH_AGG_01", "ifsc": "DEMO0000101", "bank_name": "Demo Coop"},
            provider_mode=ProviderMode.MOCK,
        ),
        GraphNode(
            node_id="upi:demo.task.mule@okfake",
            label=NodeLabel.UPI_ID,
            display_label="demo.task.mule@okfake",
            properties={"vpa": "demo.task.mule@okfake", "psp_handle": "okfake"},
            provider_mode=ProviderMode.DEMO_FIXTURE,
        ),
    ]
    edges = [
        GraphEdge(
            edge_id="edge:001",
            source_id="upi:demo.task.mule@okfake",
            target_id="bank:DEMO0000101:ACCT_HASH_AGG_01",
            label=EdgeLabel.TRANSFERS_TO,
            source_tool_call_id="tc_001_bank",
            provider_mode=ProviderMode.MOCK,
        )
    ]
    clusters = [
        SyndicateCluster(
            cluster_id="SYNDICATE-DEMO-01",
            label="Operation Demo Ring 01",
            case_ids=["DEMO-2026-001", "DEMO-2026-003"],
            case_count=2,
            cohesion_score=85.0,
            created_at_utc=datetime(2026, 12, 29, 0, 0, 0, tzinfo=UTC),
        )
    ]

    b1 = export_stix_bundle(
        case_id="DEMO-2026-001",
        case_title="Utility KYC APK Demo",
        summary="Test summary with bot990000101:DEMO_FAKE_TOKEN_NOT_REAL_0001",
        execution_mode=ExecutionMode.DEMO,
        created_at_utc="2026-12-29T00:00:00Z",
        officer_unit="Demo Cyber Cell",
        nodes=nodes,
        edges=edges,
        clusters=clusters,
        utr_numbers=["436300001234"],
        apk_hashes=[{"sha256": "a" * 64, "md5": "b" * 32, "sha1": "c" * 40}],
    )
    b2 = export_stix_bundle(
        case_id="DEMO-2026-001",
        case_title="Utility KYC APK Demo",
        summary="Test summary with bot990000101:DEMO_FAKE_TOKEN_NOT_REAL_0001",
        execution_mode=ExecutionMode.DEMO,
        created_at_utc="2026-12-29T00:00:00Z",
        officer_unit="Demo Cyber Cell",
        nodes=nodes,
        edges=edges,
        clusters=clusters,
        utr_numbers=["436300001234"],
        apk_hashes=[{"sha256": "a" * 64, "md5": "b" * 32, "sha1": "c" * 40}],
    )

    assert b1["type"] == "bundle"
    assert _STIX_ID_RE.match(b1["id"])
    assert b1["id"] == b2["id"]

    serialized = json.dumps(b1)
    assert "DEMO_FAKE_TOKEN_NOT_REAL_0001" not in serialized

    ids = {obj["id"] for obj in b1["objects"]}
    for obj in b1["objects"]:
        assert obj["spec_version"] == "2.1"
        assert _STIX_ID_RE.match(obj["id"])
        if obj["type"] in {"indicator", "malware", "intrusion-set", "report"}:
            assert "simulated-demo" in obj["labels"]
            assert obj["x_adhiksha_simulated"] is True
        if obj["type"] == "indicator":
            assert obj["pattern_type"] == "stix"
            assert obj["pattern"].startswith("[") and obj["pattern"].endswith("]")

    report_obj = next(o for o in b1["objects"] if o["type"] == "report")
    assert all(ref in ids for ref in report_obj["object_refs"])
    assert any(o["type"] == "malware" for o in b1["objects"])
    assert any(o["type"] == "intrusion-set" and o["name"] == "SYNDICATE-DEMO-01" for o in b1["objects"])
    assert any(o["type"] == "indicator" and o.get("x_adhiksha_node_type") == "UTR_NUMBER" for o in b1["objects"])
    assert any(o["type"] == "relationship" and o["relationship_type"] == "transfers-to" for o in b1["objects"])
