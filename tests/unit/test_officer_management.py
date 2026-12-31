"""Unit and API acceptance tests for admin officer management, disable/revoke, and password reset."""

from __future__ import annotations

import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient
from pydantic import SecretStr
from starlette.websockets import WebSocketDisconnect

from adhiksha.config import Settings
from adhiksha.db.database import AppDatabase
from adhiksha.main import create_app
from adhiksha.security.auth import hash_password


def _make_auth_app(tmp_path: Path) -> tuple[TestClient, object]:
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        execution_mode="demo",
        auth_mode="required",
        jwt_secret_key=SecretStr("officer-mgmt-test-jwt-secret-key-at-least-32-chars!"),
        local_officer_bootstrap_user="admin_root",
        local_officer_bootstrap_password=SecretStr("AdminRootPass#2026"),
        local_officer_bootstrap_badge="KL-ADM-01",
        local_officer_bootstrap_name="Root Admin",
        storage_root=tmp_path,
    )
    app = create_app(settings)
    return TestClient(app), app


def _login(client: TestClient, username: str, password: str) -> str:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return str(resp.json()["access_token"])


def test_legacy_officers_table_migrates_is_active_idempotently(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        CREATE TABLE schema_version (
            version TEXT PRIMARY KEY,
            applied_at_utc TEXT NOT NULL
        );
        INSERT INTO schema_version VALUES ('001_initial', '2026-01-01T00:00:00Z');
        INSERT INTO schema_version VALUES ('002_v1_hardening', '2026-01-01T00:00:00Z');
        INSERT INTO schema_version VALUES ('003_ws_tickets', '2026-01-01T00:00:00Z');
        CREATE TABLE officers (
            officer_id TEXT PRIMARY KEY,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            full_name TEXT NOT NULL,
            badge_id TEXT NOT NULL,
            unit_name TEXT NOT NULL,
            role TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            created_at_utc TEXT NOT NULL
        );
        CREATE TABLE ledger_anchors (
            anchor_id TEXT PRIMARY KEY,
            seq_id INTEGER NOT NULL,
            head_hash TEXT NOT NULL,
            key_id TEXT NOT NULL,
            signature_b64 TEXT NOT NULL,
            anchored_at_utc TEXT NOT NULL,
            actor_id TEXT NOT NULL DEFAULT 'system'
        );
        CREATE TRIGGER trg_ledger_anchors_no_update
        BEFORE UPDATE ON ledger_anchors
        BEGIN
            SELECT RAISE(ABORT, 'ledger_anchors is append-only');
        END;
        """
    )
    conn.execute(
        "INSERT INTO officers VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            "off_old_disabled",
            "old_off",
            hash_password("OldPass#2026"),
            "Old Officer",
            "KL-000",
            "Cyber",
            "investigator",
            0,
            "2026-01-01T00:00:00Z",
        ),
    )
    conn.commit()
    conn.close()

    # Run migrations twice to verify idempotency.
    db = AppDatabase(db_path)
    db.init_schema()
    with db.session() as c:
        cols = {str(r["name"]) for r in c.execute("PRAGMA table_info(officers)").fetchall()}
        assert "is_active" in cols
        assert "token_version" in cols
        row = c.execute("SELECT is_active FROM officers WHERE username = 'old_off'").fetchone()
        assert row is not None and int(row["is_active"]) == 0


def test_admin_officer_management_lifecycle_and_rbac(tmp_path: Path) -> None:
    client, app = _make_auth_app(tmp_path)
    admin_tok = _login(client, "admin_root", "AdminRootPass#2026")
    admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

    # 1. Admin creates an investigator account.
    create_resp = client.post(
        "/api/v1/auth/officers",
        headers=admin_hdr,
        json={
            "username": "si_arjun",
            "password": "InitialPass#2026",
            "full_name": "SI Arjun Nair",
            "badge_id": "KL-INV-42",
            "unit_name": "Cyberdome Kochi",
            "role": "investigator",
        },
    )
    assert create_resp.status_code == 201, create_resp.text
    created = create_resp.json()["officer"]
    assert created["username"] == "si_arjun"
    assert created["is_active"] is True
    assert "password_hash" not in created

    # 2. Officer logs in and gets a valid JWT + WS ticket.
    inv_tok = _login(client, "si_arjun", "InitialPass#2026")
    inv_hdr = {"Authorization": f"Bearer {inv_tok}"}
    assert client.get("/api/v1/auth/me", headers=inv_hdr).status_code == 200
    ticket_resp = client.post("/api/v1/ws-ticket", headers=inv_hdr, json={"case_id": "CASE-OFF"})
    assert ticket_resp.status_code == 200
    ws_ticket = str(ticket_resp.json()["ticket"])

    # 3. Non-admin gets 403 on list, create, and patch officer endpoints.
    assert client.get("/api/v1/auth/officers", headers=inv_hdr).status_code == 403
    assert (
        client.post(
            "/api/v1/auth/officers",
            headers=inv_hdr,
            json={
                "username": "unauth_u",
                "password": "Password#2026",
                "full_name": "Unauth",
                "badge_id": "XX-1",
                "role": "viewer",
            },
        ).status_code
        == 403
    )
    assert (
        client.patch(
            "/api/v1/auth/officers/si_arjun",
            headers=inv_hdr,
            json={"is_active": False},
        ).status_code
        == 403
    )

    # 4. Admin cannot disable their own account (HTTP 400 CANNOT_DISABLE_SELF).
    self_resp = client.patch(
        "/api/v1/auth/officers/admin_root",
        headers=admin_hdr,
        json={"is_active": False},
    )
    assert self_resp.status_code == 400
    assert self_resp.json()["error_code"] == "CANNOT_DISABLE_SELF"

    # 5. Admin disables si_arjun -> login returns 403 ACCOUNT_DISABLED, active session & WS ticket rejected.
    dis_resp = client.patch(
        "/api/v1/auth/officers/si_arjun",
        headers=admin_hdr,
        json={"is_active": False},
    )
    assert dis_resp.status_code == 200
    assert dis_resp.json()["officer"]["is_active"] is False

    login_disabled = client.post(
        "/api/v1/auth/login",
        json={"username": "si_arjun", "password": "InitialPass#2026"},
    )
    assert login_disabled.status_code == 403
    assert login_disabled.json()["error_code"] == "ACCOUNT_DISABLED"

    me_disabled = client.get("/api/v1/auth/me", headers=inv_hdr)
    assert me_disabled.status_code == 403
    assert me_disabled.json()["error_code"] == "ACCOUNT_DISABLED"

    try:
        with client.websocket_connect(f"/ws/cases/CASE-OFF/stream?last_seq=0&ticket={ws_ticket}"):
            raise AssertionError("Expected disabled officer WS ticket rejection")
    except WebSocketDisconnect as exc:
        assert exc.code == 4401

    # 6. Admin re-enables si_arjun -> old JWT stays revoked (401 SESSION_REVOKED), fresh login works.
    en_resp = client.patch(
        "/api/v1/auth/officers/si_arjun",
        headers=admin_hdr,
        json={"is_active": True},
    )
    assert en_resp.status_code == 200
    assert en_resp.json()["officer"]["is_active"] is True

    me_revoked = client.get("/api/v1/auth/me", headers=inv_hdr)
    assert me_revoked.status_code == 401
    assert me_revoked.json()["error_code"] == "SESSION_REVOKED"

    # 7. Admin resets password -> stored as salted scrypt hash, old password fails, new works.
    reset_resp = client.patch(
        "/api/v1/auth/officers/si_arjun",
        headers=admin_hdr,
        json={"password": "NewStrongPass#2027"},
    )
    assert reset_resp.status_code == 200
    with app.state.container.app_db.session() as conn:  # type: ignore[attr-defined]
        stored = conn.execute(
            "SELECT password_hash FROM officers WHERE username = 'si_arjun'"
        ).fetchone()
    assert stored is not None
    assert str(stored["password_hash"]).startswith("scrypt$")
    assert "NewStrongPass#2027" not in str(stored["password_hash"])

    assert (
        client.post(
            "/api/v1/auth/login",
            json={"username": "si_arjun", "password": "InitialPass#2026"},
        ).status_code
        == 401
    )
    new_tok = _login(client, "si_arjun", "NewStrongPass#2027")
    assert (
        client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {new_tok}"}).status_code
        == 200
    )

    # 8. Nonexistent officer returns 404.
    assert (
        client.patch(
            "/api/v1/auth/officers/does_not_exist",
            headers=admin_hdr,
            json={"is_active": False},
        ).status_code
        == 404
    )
