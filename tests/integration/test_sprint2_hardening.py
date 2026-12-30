"""Integration tests covering Sprint 2 hardening (P1-1, P1-2, P1-4, P1-5, P1-6, P1-7, P1-8)."""

from __future__ import annotations

import asyncio
from pathlib import Path

from fastapi.testclient import TestClient

from adhiksha.agents.action_agent import _build_ranked_leads
from adhiksha.agents.osint_agent import PIVOTABLE_TYPES
from adhiksha.config import Settings
from adhiksha.main import create_app
from adhiksha.reports.stix_exporter import _pattern_for_node
from adhiksha.schemas.enums import (
    CaseStatus,
    IOCType,
    LedgerEventType,
    NodeLabel,
    ProviderMode,
)
from adhiksha.schemas.graph import GraphNode, OpsecLink


def test_p1_4_stix_fallback_pattern_is_strictly_compliant() -> None:
    node = GraphNode(
        node_id="custom:abc",
        label=NodeLabel.APK,
        display_label="com.evil.'test'",
        properties={},
        case_ids=["CASE-1"],
        provider_mode=ProviderMode.DEMO_FIXTURE,
    )
    pattern, ext = _pattern_for_node(node)
    assert "artifact:payload_bin" not in pattern
    assert pattern == "[x-adhiksha-entity:value = 'com.evil.\\'test\\'']"
    assert ext["x_adhiksha_entity_label"] == NodeLabel.APK.value


def test_p1_2_apk_sha256_is_pivotable() -> None:
    assert IOCType.APK_SHA256 in PIVOTABLE_TYPES
    assert IOCType.URL in PIVOTABLE_TYPES


def test_p1_8_ranked_leads_preserve_per_node_provider_mode() -> None:
    links = [
        OpsecLink(
            node_id="ip:198.51.100.1",
            node_type="IP",
            display_label="198.51.100.1",
            opsec_score=82.0,
            jurisdiction_tier="indian_domestic",
            uniqueness_score=0.9,
            linked_case_count=1,
            rationale="Live IP evidence",
            evidence_tool_call_ids=["tc_live"],
        ),
        OpsecLink(
            node_id="bank:123456:SBIN0001",
            node_type="BankAccount",
            display_label="123456:SBIN0001",
            opsec_score=91.0,
            jurisdiction_tier="indian_domestic",
            uniqueness_score=0.95,
            linked_case_count=1,
            rationale="Mock govt stub evidence",
            evidence_tool_call_ids=["tc_mock"],
        ),
    ]
    leads = _build_ranked_leads(
        links,
        ProviderMode.LIVE,
        {"tc_live", "tc_mock"},
        {"ip:198.51.100.1": ProviderMode.LIVE, "bank:123456:SBIN0001": ProviderMode.MOCK},
        {"tc_live": ProviderMode.LIVE, "tc_mock": ProviderMode.MOCK},
    )
    assert leads[0].provider_mode == ProviderMode.LIVE
    assert leads[1].provider_mode == ProviderMode.MOCK


def test_p1_5_p1_6_migrations_unit_priority_and_startup_recovery(tmp_path: Path) -> None:
    cfg = Settings(
        _env_file=None,  # type: ignore[call-arg]
        execution_mode="demo",
        llm_provider="mock_deterministic",
        hitl_enabled=False,
        storage_root=tmp_path / "storage",
    )
    app = create_app(cfg)
    with TestClient(app) as client:
        # P1-5: First-class investigating_unit & priority columns (clean complaint_text).
        r_crit = client.post(
            "/api/v1/cases",
            json={
                "title": "Critical Cyberdome Case",
                "complaint_text": "Clean FIR text only.",
                "investigating_unit": "Cyberdome Kochi",
                "priority": "critical",
                "auto_run": False,
            },
        )
        assert r_crit.status_code == 201
        cid_crit = r_crit.json()["case_id"]

        r_norm = client.post(
            "/api/v1/cases",
            json={
                "title": "Normal Station Case",
                "complaint_text": "Normal report.",
                "investigating_unit": "Thrissur Station",
                "priority": "normal",
                "auto_run": False,
            },
        )
        assert r_norm.status_code == 201

        detail = client.get(f"/api/v1/cases/{cid_crit}").json()
        assert detail["investigating_unit"] == "Cyberdome Kochi"
        assert detail["priority"] == "critical"
        assert "[Unit:" not in detail["raw_complaint_text"]

        filtered = client.get("/api/v1/cases?unit=Cyberdome+Kochi&priority=critical").json()
        assert filtered["total"] == 1
        assert filtered["items"][0]["case_id"] == cid_crit

        sorted_res = client.get("/api/v1/cases?sort_by=priority_desc").json()
        assert sorted_res["items"][0]["case_id"] == cid_crit

        # P1-6: Simulate crash leaving case stuck in 'running' -> startup recovery transitions to 'partial' + ERROR ledger.
        with app.state.container.app_db.session() as conn:
            conn.execute("UPDATE cases SET status = 'running' WHERE case_id = ?", (cid_crit,))

    # Re-create app (simulates server restart triggering lifespan recovery).
    app2 = create_app(cfg)
    with TestClient(app2) as client2:
        after = client2.get(f"/api/v1/cases/{cid_crit}").json()
        assert after["status"] == CaseStatus.PARTIAL.value
        ledger = client2.get(f"/api/v1/ledger/cases/{cid_crit}").json()["items"]
        assert any(
            e["event_type"] == LedgerEventType.ERROR.value
            and e["metadata"].get("reason") == "server_restart_recovery"
            for e in ledger
        )


def test_p1_1_anti_canary_re_pauses_before_depth_1_and_p1_7_case_node_sync(tmp_path: Path) -> None:
    cfg = Settings(
        _env_file=None,  # type: ignore[call-arg]
        execution_mode="demo",
        llm_provider="mock_deterministic",
        hitl_enabled=True,
        hitl_auto_approve_demo=False,
        hitl_require_per_hop=True,
        storage_root=tmp_path / "storage",
    )
    app = create_app(cfg)
    container = app.state.container

    with TestClient(app) as client:
        cid = client.post("/api/v1/cases/demo/DEMO-2026-003?auto_run=false").json()["case_id"]
        asyncio.run(container.runner.execute_run(cid))

        # Gate #1 initial pause (depth 0).
        c1 = client.get(f"/api/v1/cases/{cid}").json()
        assert c1["status"] == CaseStatus.AWAITING_APPROVAL.value
        assert c1["pending_hitl_gate"]["gate_name"] == "osint_approval_gate"

        # Approve depth-0 ONLY (anti-canary default).
        asyncio.run(
            container.runner.execute_resume(
                cid,
                {
                    "decision": "approve",
                    "osint_hop_approval_scope": "depth_0_only",
                    "officer_id": "IO-CANARY-01",
                },
            )
        )
        # Newly discovered depth-1 IOCs MUST trigger a second osint_approval_gate pause!
        c2 = client.get(f"/api/v1/cases/{cid}").json()
        assert c2["status"] == CaseStatus.AWAITING_APPROVAL.value
        assert c2["pending_hitl_gate"]["gate_name"] == "osint_approval_gate"
        assert c2["pending_hitl_gate"]["pivot_depth"] >= 1

        # Confirm newly wired OSINT tools were actually scheduled on depth 0.
        pivots = client.get(f"/api/v1/cases/{cid}/osint-pivots").json()["items"]
        assert pivots

        # Now skip follow-up hops -> proceeds to Graph -> Gate #2 -> Action.
        asyncio.run(
            container.runner.execute_resume(
                cid,
                {"decision": "skip", "officer_id": "IO-CANARY-01"},
            )
        )
        c3 = client.get(f"/api/v1/cases/{cid}").json()
        assert c3["pending_hitl_gate"]["gate_name"] == "legal_notice_approval_gate"

        asyncio.run(
            container.runner.execute_resume(
                cid,
                {"decision": "approve", "officer_id": "IO-CANARY-01"},
            )
        )
        final_case = client.get(f"/api/v1/cases/{cid}").json()
        assert final_case["status"] in {CaseStatus.COMPLETED.value, CaseStatus.PARTIAL.value}

        # P1-7: Verify Graph Case node status is synchronized with final relational status!
        node_resp = client.get(f"/api/v1/graph/nodes/case:{cid}")
        assert node_resp.status_code == 200
        assert node_resp.json()["node"]["properties"]["status"] == final_case["status"]
