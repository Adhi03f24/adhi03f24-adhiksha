"""Integration tests for full 3-case pipeline, FastAPI REST routes, STIX/PDF/JSON exports, and WS ?last_seq= replay."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from fastapi.testclient import TestClient

from adhiksha.config import Settings
from adhiksha.main import create_app


def test_full_three_case_pipeline_exports_and_ws_replay(tmp_path: Path) -> None:
    cfg = Settings(
        _env_file=None,  # type: ignore[call-arg]
        execution_mode="demo",
        llm_provider="mock_deterministic",
        hitl_enabled=True,
        hitl_auto_approve_demo=True,
        storage_root=tmp_path / "storage",
    )
    app = create_app(cfg)
    container = app.state.container

    with TestClient(app) as client:
        health = client.get("/api/v1/health")
        assert health.status_code == 200
        assert health.json()["ledger_valid"] is True
        assert health.json()["graph_backend"] == "sqlite_networkx"

        adapters = client.get("/api/v1/adapters").json()["adapters"]
        assert len(adapters) >= 4

        # Load all 3 synthetic syndicate demo cases and run sequentially so clustering converges cleanly.
        load_resp = client.post("/api/v1/cases/demo/load-all-syndicate?auto_run=false")
        assert load_resp.status_code == 201
        case_ids = load_resp.json()["case_ids"]
        assert case_ids == ["DEMO-2026-001", "DEMO-2026-002", "DEMO-2026-003"]

        for cid in case_ids:
            asyncio.run(container.runner.execute_run(cid))

        # Check DEMO-2026-003 OCR extracted UTR/UPI/phone cleanly.
        re_003 = client.get("/api/v1/cases/DEMO-2026-003/re-report").json()
        assert len(re_003["image_ocr_results"]) == 1
        ocr_rec = re_003["image_ocr_results"][0]
        assert "436300001234" in ocr_rec["extracted_utrs"]
        assert "demo.task.mule@okfake" in ocr_rec["extracted_upis"]
        assert "+919000000101" in ocr_rec["extracted_phones"]

        # Check DEMO-2026-001 APK RE + DEMO-2026-002 Web detonation ran.
        re_001 = client.get("/api/v1/cases/DEMO-2026-001/re-report").json()
        assert len(re_001["apk_results"]) == 1
        re_002 = client.get("/api/v1/cases/DEMO-2026-002/re-report").json()
        assert len(re_002["web_results"]) == 1

        # Verify all 3 cases clustered into SYNDICATE-DEMO-01.
        syndicates = client.get("/api/v1/syndicates").json()["items"]
        assert len(syndicates) >= 1
        syn = client.get("/api/v1/syndicates/SYNDICATE-DEMO-01").json()
        assert set(syn["case_ids"]) == {"DEMO-2026-001", "DEMO-2026-002", "DEMO-2026-003"}

        # Verify action plan, draft notice approval, JSON, PDF, and STIX 2.1 exports.
        plan = client.get("/api/v1/cases/DEMO-2026-001/action-plan").json()
        assert plan["hypothesis"]["uses_simulated_evidence"] is True
        assert len(plan["ranked_leads"]) >= 1

        notices = client.get("/api/v1/cases/DEMO-2026-001/legal-notices").json()["items"]
        assert len(notices) >= 1
        approve_resp = client.post(
            f"/api/v1/cases/DEMO-2026-001/legal-notices/{notices[0]['notice_id']}/approve",
            json={
                "officer_name": "SI Demo Officer",
                "officer_badge_id": "KL-DEMO-404",
                "station_name": "Demo Cyber Crime PS",
            },
        )
        assert approve_resp.status_code == 200
        assert approve_resp.json()["ledger_entry_hash"]

        rpt_json = client.get("/api/v1/cases/DEMO-2026-001/report/json")
        assert rpt_json.status_code == 200
        rj = rpt_json.json()
        assert "bsa_section_63" in rj
        assert "simulated-demo" in rj["labels"]
        assert "DEMO_FAKE_TOKEN_NOT_REAL_0001" not in json.dumps(rj)

        rpt_pdf = client.get("/api/v1/cases/DEMO-2026-001/report/pdf")
        assert rpt_pdf.status_code == 200
        assert rpt_pdf.headers["content-type"].startswith("application/pdf")
        assert rpt_pdf.content.startswith(b"%PDF-1.")

        rpt_stix = client.get("/api/v1/cases/DEMO-2026-001/report/stix")
        assert rpt_stix.status_code == 200
        assert rpt_stix.headers["content-type"].startswith("application/stix+json")
        stix_body = rpt_stix.json()
        assert stix_body["type"] == "bundle"
        assert "DEMO_FAKE_TOKEN_NOT_REAL_0001" not in json.dumps(stix_body)
        assert any(o.get("x_adhiksha_simulated") is True for o in stix_body["objects"])

        # Verify WebSocket ?last_seq= replay returns strictly ordered non-overlapping events.
        with client.websocket_connect("/ws/cases/DEMO-2026-001/stream?last_seq=0") as ws:
            first_batch = [ws.receive_json() for _ in range(5)]
        seqs_first = [e["seq"] for e in first_batch]
        assert seqs_first == [1, 2, 3, 4, 5]

        # Reconnect strictly after seq 3 and confirm replay starts at 4 (zero drops/duplicates!).
        with client.websocket_connect("/ws/cases/DEMO-2026-001/stream?last_seq=3") as ws:
            second_batch = [ws.receive_json() for _ in range(3)]
        assert [e["seq"] for e in second_batch] == [4, 5, 6]

        # Soft-archive case does NOT break ledger integrity!
        arch = client.delete("/api/v1/cases/DEMO-2026-002")
        assert arch.status_code == 200
        assert client.get("/api/v1/ledger/verify").json()["valid"] is True


def test_api_key_auth_and_error_envelope(tmp_path: Path) -> None:
    cfg = Settings(
        _env_file=None,  # type: ignore[call-arg]
        adhiksha_api_key="test-secret-api-key",  # type: ignore[arg-type]
        execution_mode="demo",
        storage_root=tmp_path / "storage",
    )
    app = create_app(cfg)
    with TestClient(app) as client:
        assert client.get("/api/v1/health").status_code == 200
        denied = client.get("/api/v1/cases")
        assert denied.status_code == 401
        assert denied.json()["error_code"] == "UNAUTHORIZED"

        ok = client.get("/api/v1/cases", headers={"X-API-Key": "test-secret-api-key"})
        assert ok.status_code == 200
        not_found = client.get("/api/v1/cases/DOES-NOT-EXIST", headers={"X-API-Key": "test-secret-api-key"})
        assert not_found.status_code == 404
        assert not_found.json()["error_code"] == "CASE_NOT_FOUND"
