"""Security tests covering Sprint 1 P0 hardening: streaming 413 cap, RFC 5987 headers, JWT RBAC, non-repudiation & WS tickets."""

from __future__ import annotations

import io
from pathlib import Path

from fastapi.testclient import TestClient
from pydantic import SecretStr
from starlette.websockets import WebSocketDisconnect

from adhiksha.api.http_headers import safe_content_disposition
from adhiksha.config import Settings
from adhiksha.main import create_app


def _make_auth_client(tmp_path: Path, *, max_apk_mb: int = 1) -> tuple[TestClient, object]:
    settings = Settings(
        execution_mode="demo",
        auth_mode="required",
        jwt_secret_key=SecretStr("s1-test-jwt-signing-secret-must-be-at-least-32-chars!"),
        local_officer_bootstrap_user="admin_test",
        local_officer_bootstrap_password=SecretStr("StrongPilotPass#2026"),
        local_officer_bootstrap_badge="KL-ADM-01",
        local_officer_bootstrap_name="Chief Admin",
        apk_max_upload_mb=max_apk_mb,
        storage_root=tmp_path,
    )
    app = create_app(settings)
    return TestClient(app), app


def _login(client: TestClient, username: str, password: str) -> str:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return str(resp.json()["access_token"])


def test_p0_4_rfc5987_safe_content_disposition() -> None:
    malicious = 'evil"\r\nX-Injected: yes;foo\\bar.apk'
    header = safe_content_disposition("attachment", malicious)
    assert "\r" not in header
    assert "\n" not in header
    assert "filename*=UTF-8''" in header
    # Embedded quote/backslash must never escape filename="..." parameter.
    quoted = header.split('filename="', 1)[1].split('"', 1)[0]
    assert '"' not in quoted
    assert "\\" not in quoted
    assert ";" not in quoted


def test_p0_3_bounded_streaming_upload_rejects_oversized_413(tmp_path: Path) -> None:
    client, _ = _make_auth_client(tmp_path, max_apk_mb=1)
    token = _login(client, "admin_test", "StrongPilotPass#2026")
    headers = {"Authorization": f"Bearer {token}"}

    # 1.2 MiB valid-magic APK payload exceeds 1 MiB APK cap.
    oversized = b"PK\x03\x04" + b"A" * (1024 * 1024 + 200_000)
    resp = client.post(
        "/api/v1/cases/upload",
        headers=headers,
        files={"file": ("huge.apk", io.BytesIO(oversized), "application/vnd.android.package-archive")},
        data={"title": "Oversized test", "auto_run": "false"},
    )
    assert resp.status_code == 413
    assert resp.json()["error_code"] == "FILE_TOO_LARGE"
    # Confirm no orphaned staging temp file remains.
    assert list(tmp_path.glob("upload_*.part")) == []


def test_p0_5_jwt_rbac_and_ledger_non_repudiation(tmp_path: Path) -> None:
    client, app = _make_auth_client(tmp_path)

    # Unauthenticated request rejected with 401.
    assert client.get("/api/v1/cases").status_code == 401

    admin_token = _login(client, "admin_test", "StrongPilotPass#2026")
    admin_hdr = {"Authorization": f"Bearer {admin_token}"}

    # Provision viewer, investigator, and supervisor_approver officers.
    for uname, role, badge in [
        ("viewer_01", "viewer", "KL-VW-01"),
        ("inv_01", "investigator", "KL-INV-01"),
        ("sup_01", "supervisor_approver", "KL-SUP-01"),
    ]:
        r = client.post(
            "/api/v1/auth/officers",
            headers=admin_hdr,
            json={
                "username": uname,
                "password": f"Pass_{uname}_2026!",
                "full_name": f"Officer {uname}",
                "badge_id": badge,
                "unit_name": "Cyberdome Kochi",
                "role": role,
            },
        )
        assert r.status_code == 201, r.text

    viewer_hdr = {"Authorization": f"Bearer {_login(client, 'viewer_01', 'Pass_viewer_01_2026!')}"}
    inv_hdr = {"Authorization": f"Bearer {_login(client, 'inv_01', 'Pass_inv_01_2026!')}"}
    sup_hdr = {"Authorization": f"Bearer {_login(client, 'sup_01', 'Pass_sup_01_2026!')}"}

    # Viewer can read but cannot create or archive.
    assert client.get("/api/v1/cases", headers=viewer_hdr).status_code == 200
    assert (
        client.post("/api/v1/cases", headers=viewer_hdr, json={"title": "Denied", "officer_id": "SPOOF"}).status_code
        == 403
    )

    # Investigator creates case attempting to spoof officer_id — ledger MUST record verified JWT principal.
    created = client.post(
        "/api/v1/cases",
        headers=inv_hdr,
        json={"title": "Non-repudiation test", "officer_id": "SPOOFED-BOSS-999"},
    )
    assert created.status_code == 201, created.text
    case_id = str(created.json()["case_id"])

    case_detail = client.get(f"/api/v1/cases/{case_id}", headers=inv_hdr).json()
    assert case_detail["officer_id"].startswith("KL-INV-01:off_")
    assert "SPOOFED" not in case_detail["officer_id"]

    ledger_entries = app.state.container.ledger.list_entries(case_id=case_id)
    assert ledger_entries[0].actor_id.startswith("KL-INV-01:off_")
    assert ledger_entries[0].metadata["auth_method"] == "local_jwt"

    # Investigator cannot archive (admin only) or approve legal notice (supervisor_approver+).
    assert client.delete(f"/api/v1/cases/{case_id}", headers=inv_hdr).status_code == 403
    assert (
        client.post(
            f"/api/v1/cases/{case_id}/legal-notices/missing/approve",
            headers=inv_hdr,
            json={"officer_name": "Spoof", "officer_badge_id": "SPOOF", "station_name": "Fake"},
        ).status_code
        == 403
    )
    # Supervisor passes RBAC check (gets 404 for nonexistent notice, not 403).
    assert (
        client.post(
            f"/api/v1/cases/{case_id}/legal-notices/missing/approve",
            headers=sup_hdr,
            json={"officer_name": "Spoof", "officer_badge_id": "SPOOF", "station_name": "Fake"},
        ).status_code
        == 404
    )
    # Admin can archive.
    assert client.delete(f"/api/v1/cases/{case_id}", headers=admin_hdr).status_code == 200


def test_p0_2_single_use_ws_ticket_prevents_replay_and_cross_case(tmp_path: Path) -> None:
    client, _ = _make_auth_client(tmp_path)
    token = _login(client, "admin_test", "StrongPilotPass#2026")
    hdr = {"Authorization": f"Bearer {token}"}

    # Unauthenticated WS connect fails with 4401.
    try:
        with client.websocket_connect("/ws/cases/CASE-A/stream?last_seq=0") as ws:
            ws.receive_json()
        raise AssertionError("Expected WebSocket close 4401")
    except WebSocketDisconnect as exc:
        assert exc.code == 4401

    # Issue ticket for CASE-A.
    ticket_resp = client.post("/api/v1/ws-ticket", headers=hdr, json={"case_id": "CASE-A"})
    assert ticket_resp.status_code == 200
    ticket = str(ticket_resp.json()["ticket"])

    # Wrong case_id MUST be rejected.
    try:
        with client.websocket_connect(f"/ws/cases/CASE-B/stream?last_seq=0&ticket={ticket}") as ws:
            ws.receive_json()
        raise AssertionError("Expected cross-case WS ticket rejection")
    except WebSocketDisconnect as exc:
        assert exc.code == 4401

    # Ticket was atomically consumed on failed attempt; re-issue for valid happy path + replay check.
    ticket2 = str(client.post("/api/v1/ws-ticket", headers=hdr, json={"case_id": "CASE-A"}).json()["ticket"])
    with client.websocket_connect(f"/ws/cases/CASE-A/stream?last_seq=0&ticket={ticket2}"):
        pass

    # Replay MUST fail.
    try:
        with client.websocket_connect(f"/ws/cases/CASE-A/stream?last_seq=0&ticket={ticket2}") as ws:
            ws.receive_json()
        raise AssertionError("Expected replayed WS ticket rejection")
    except WebSocketDisconnect as exc:
        assert exc.code == 4401
