"""End-to-end Safe Demo Syndicate verification (fresh DB -> 3 cases -> HITL -> SYNDICATE-DEMO-01 -> PDF/JSON/STIX -> Ledger)."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path

from fastapi.testclient import TestClient

from adhiksha.config import Settings
from adhiksha.main import create_app
from adhiksha.schemas.enums import CaseStatus


def test_e2e_safe_demo_syndicate_hitl_exports_and_zero_serde_warnings(
    tmp_path: Path,
    caplog: object,
) -> None:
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
        # 1. Load all 3 synthetic syndicate fixtures.
        load_resp = client.post("/api/v1/cases/demo/load-all-syndicate?auto_run=false")
        assert load_resp.status_code == 201
        case_ids = load_resp.json()["case_ids"]
        assert case_ids == ["DEMO-2026-001", "DEMO-2026-002", "DEMO-2026-003"]

        # 2. Run every case through BOTH real HITL interrupt() gates.
        for cid in case_ids:
            asyncio.run(container.runner.execute_run(cid))
            c1 = client.get(f"/api/v1/cases/{cid}").json()
            assert c1["status"] == CaseStatus.AWAITING_APPROVAL.value
            assert c1["pending_hitl_gate"]["gate_name"] == "osint_approval_gate"

            asyncio.run(
                container.runner.execute_resume(
                    cid,
                    {
                        "decision": "approve",
                        "osint_hop_approval_scope": "up_to_max_depth",
                        "officer_id": "IO-E2E-01",
                        "note": "Approve OSINT",
                    },
                )
            )
            c2 = client.get(f"/api/v1/cases/{cid}").json()
            assert c2["status"] == CaseStatus.AWAITING_APPROVAL.value
            assert c2["pending_hitl_gate"]["gate_name"] == "legal_notice_approval_gate"

            asyncio.run(
                container.runner.execute_resume(
                    cid,
                    {"decision": "approve", "officer_id": "IO-E2E-01", "note": "Approve Notices"},
                )
            )
            cf = client.get(f"/api/v1/cases/{cid}").json()
            assert cf["status"] in {CaseStatus.COMPLETED.value, CaseStatus.PARTIAL.value}

        # 3. Verify cross-case syndicate backfill updated ALL 3 cases (including DEMO-2026-001).
        for cid in case_ids:
            detail = client.get(f"/api/v1/cases/{cid}").json()
            assert detail["primary_syndicate_id"] == "SYNDICATE-DEMO-01"

        # 4. Verify global graph clusters into SYNDICATE-DEMO-01 and highlights domestic mule account.
        graph = client.get("/api/v1/graph/global?exclude_supernodes=true").json()
        assert any(c["cluster_id"] == "SYNDICATE-DEMO-01" and c["case_count"] == 3 for c in graph["clusters"])
        top_opsec = graph["weakest_opsec_links"][0]
        assert top_opsec["jurisdiction_tier"] == "indian_domestic"
        assert top_opsec["opsec_score"] >= 85.0

        # 5. Verify DEMO-2026-003 OCR receipt extraction.
        re_003 = client.get("/api/v1/cases/DEMO-2026-003/re-report").json()
        assert "436300001234" in re_003["image_ocr_results"][0]["extracted_utrs"]
        assert "demo.task.mule@okfake" in re_003["image_ocr_results"][0]["extracted_upis"]

        # 6. Verify BSA Sec 63 PDF, Evidence JSON, and STIX 2.1 exports contain zero raw secrets.
        pdf = client.get("/api/v1/cases/DEMO-2026-001/report/pdf")
        assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF-1.")
        rpt_json = client.get("/api/v1/cases/DEMO-2026-001/report/json").json()
        assert "bsa_section_63" in rpt_json
        assert "simulated-demo" in rpt_json["labels"]
        assert "DEMO_FAKE_TOKEN_NOT_REAL_0001" not in json.dumps(rpt_json)
        stix = client.get("/api/v1/cases/DEMO-2026-001/report/stix")
        assert stix.status_code == 200
        assert stix.headers["content-type"].startswith("application/stix+json")
        assert "DEMO_FAKE_TOKEN_NOT_REAL_0001" not in json.dumps(stix.json())

        # 7. Verify unbroken cryptographic ledger hash chain across all 3 cases.
        verify = client.get("/api/v1/ledger/verify").json()
        assert verify["valid"] is True
        assert verify["checked_entries"] >= 40

    # 8. Confirm explicit JsonPlusSerializer allowlist emits zero unregistered-type warnings.
    if hasattr(caplog, "records"):
        records = [r for r in caplog.records if isinstance(r, logging.LogRecord)]
        serde_warns = [r.getMessage() for r in records if "unregistered type" in r.getMessage().lower()]
        assert serde_warns == [], f"Unexpected LangGraph serde warnings: {serde_warns}"
