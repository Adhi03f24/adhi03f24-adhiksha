"""Integration tests for LangGraph native interrupt() HITL gates, SqliteSaver, /resume API, and ledger logging."""

from __future__ import annotations

import asyncio
from pathlib import Path

from fastapi.testclient import TestClient

from adhiksha.config import Settings
from adhiksha.main import create_app
from adhiksha.schemas.enums import CaseStatus, LedgerEventType


def test_hitl_both_interrupt_gates_pause_checkpoint_resume_and_skip(tmp_path: Path) -> None:
    cfg = Settings(
        _env_file=None,  # type: ignore[call-arg]
        execution_mode="demo",
        llm_provider="mock_deterministic",
        hitl_enabled=True,
        hitl_auto_approve_demo=False,
        storage_root=tmp_path / "storage",
    )
    app = create_app(cfg)
    container = app.state.container

    with TestClient(app) as client:
        resp = client.post("/api/v1/cases/demo/DEMO-2026-003?auto_run=false")
        assert resp.status_code == 201
        case_id = resp.json()["case_id"]

        # 1. Run until HITL Interrupt #1 (osint_approval_gate).
        asyncio.run(container.runner.execute_run(case_id))
        assert cfg.checkpoints_db_path.is_file()

        case_after_g1 = client.get(f"/api/v1/cases/{case_id}").json()
        assert case_after_g1["status"] == CaseStatus.AWAITING_APPROVAL.value
        assert case_after_g1["pending_hitl_gate"]["gate_name"] == "osint_approval_gate"

        # Confirm HITL_PAUSED logged immutably.
        ledger_1 = client.get(f"/api/v1/ledger/cases/{case_id}").json()["items"]
        assert any(e["event_type"] == LedgerEventType.HITL_PAUSED.value for e in ledger_1)

        # Resume with mismatching gate name -> 409 conflict.
        bad = client.post(
            f"/api/v1/cases/{case_id}/resume",
            json={
                "gate_name": "legal_notice_approval_gate",
                "decision": "approve",
                "officer_id": "IO-KL-101",
            },
        )
        assert bad.status_code == 409

        # 2. Resume Gate #1 cleanly with explicit follow-up hop scope -> executes OSINT + Graph -> pauses at Gate #2!
        asyncio.run(
            container.runner.execute_resume(
                case_id,
                {
                    "decision": "approve",
                    "osint_hop_approval_scope": "up_to_max_depth",
                    "officer_id": "IO-KL-101",
                    "note": "Approved demo OSINT",
                },
            )
        )
        case_after_g2 = client.get(f"/api/v1/cases/{case_id}").json()
        assert case_after_g2["status"] == CaseStatus.AWAITING_APPROVAL.value
        assert case_after_g2["pending_hitl_gate"]["gate_name"] == "legal_notice_approval_gate"

        # 3. Resume Gate #2 via approve -> completes with draft notices + PDF/JSON/STIX exports!
        asyncio.run(
            container.runner.execute_resume(
                case_id,
                {"decision": "approve", "officer_id": "IO-KL-101", "note": "Draft notices authorized"},
            )
        )
        final_case = client.get(f"/api/v1/cases/{case_id}").json()
        assert final_case["status"] in {CaseStatus.COMPLETED.value, CaseStatus.PARTIAL.value}
        assert final_case["pending_hitl_gate"] is None

        notices = client.get(f"/api/v1/cases/{case_id}/legal-notices").json()["items"]
        assert len(notices) >= 1
        assert all("DRAFT — REQUIRES INVESTIGATING OFFICER APPROVAL" in n["watermark"] for n in notices)

        # Verify 2 HITL_PAUSED + 2 HITL_DECISION entries and unbroken hash chain!
        all_ledger = client.get(f"/api/v1/ledger/cases/{case_id}").json()["items"]
        paused = [e for e in all_ledger if e["event_type"] == LedgerEventType.HITL_PAUSED.value]
        decided = [e for e in all_ledger if e["event_type"] == LedgerEventType.HITL_DECISION.value]
        assert len(paused) == 2
        assert len(decided) == 2
        assert client.get("/api/v1/ledger/verify").json()["valid"] is True


def test_hitl_resume_api_endpoint_and_skip_legal_notices(tmp_path: Path) -> None:
    cfg = Settings(
        _env_file=None,  # type: ignore[call-arg]
        execution_mode="demo",
        llm_provider="mock_deterministic",
        hitl_enabled=True,
        hitl_auto_approve_demo=False,
        storage_root=tmp_path / "storage",
    )
    app = create_app(cfg)
    container = app.state.container

    with TestClient(app) as client:
        case_id = client.post("/api/v1/cases/demo/DEMO-2026-003?auto_run=false").json()["case_id"]
        asyncio.run(container.runner.execute_run(case_id))

        # Use the real REST /resume endpoint with skip on Gate #1 (skips external OSINT).
        r1 = client.post(
            f"/api/v1/cases/{case_id}/resume",
            json={"gate_name": "osint_approval_gate", "decision": "skip", "officer_id": "IO-KL-202"},
        )
        assert r1.status_code == 202
        assert r1.json()["status"] == CaseStatus.RUNNING.value

        # Wait briefly for background task created inside Starlette thread loop to settle at Gate #2.
        import time

        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            c = client.get(f"/api/v1/cases/{case_id}").json()
            if c["status"] == CaseStatus.AWAITING_APPROVAL.value and c["pending_hitl_gate"]["gate_name"] == "legal_notice_approval_gate":
                break
            time.sleep(0.1)

        c2 = client.get(f"/api/v1/cases/{case_id}").json()
        assert c2["pending_hitl_gate"]["gate_name"] == "legal_notice_approval_gate"

        # Skip Gate #2 -> report only, zero draft notices generated.
        r2 = client.post(
            f"/api/v1/cases/{case_id}/resume",
            json={"gate_name": "legal_notice_approval_gate", "decision": "skip", "officer_id": "IO-KL-202"},
        )
        assert r2.status_code == 202

        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            c = client.get(f"/api/v1/cases/{case_id}").json()
            if c["status"] in {CaseStatus.COMPLETED.value, CaseStatus.PARTIAL.value}:
                break
            time.sleep(0.1)

        assert client.get(f"/api/v1/cases/{case_id}/legal-notices").json()["items"] == []
        assert client.get(f"/api/v1/cases/{case_id}/report/stix").status_code == 200
        assert client.get(f"/api/v1/cases/{case_id}/report/pdf").status_code == 200
        assert client.get("/api/v1/ledger/verify").json()["valid"] is True
