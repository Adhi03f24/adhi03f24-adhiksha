"""Unit tests for Ed25519 signed ledger checkpoint anchors and full-DB replacement detection (P2-5)."""

from __future__ import annotations

import base64
import json
import sqlite3
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from adhiksha.config import Settings
from adhiksha.db.database import AppDatabase
from adhiksha.ledger.anchors import LedgerAnchorManager
from adhiksha.ledger.sqlite_ledger import SQLiteForensicLedger
from adhiksha.main import create_app
from adhiksha.schemas.enums import ActorType, LedgerEventType


def _gen_ed25519_seed_b64() -> tuple[str, str]:
    pk = Ed25519PrivateKey.generate()
    priv_raw = pk.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = pk.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(priv_raw).decode("ascii"), base64.b64encode(pub_raw).decode("ascii")


def _append_sample(ledger: SQLiteForensicLedger, case_id: str = "CASE-A") -> None:
    ledger.append(
        case_id=case_id,
        event_type=LedgerEventType.INTAKE,
        actor_type=ActorType.OFFICER,
        actor_id="IO-01",
        tool_call_id="tc_1",
        input_sha256="a" * 64,
        output_sha256="b" * 64,
    )


def test_anchor_sign_verify_and_mirror(tmp_path: Path) -> None:
    priv_b64, _ = _gen_ed25519_seed_b64()
    mirror = tmp_path / "anchors.jsonl"
    settings = Settings(
        storage_root=tmp_path,
        execution_mode="demo",
        auth_mode="optional",
        mcp_transport="in_process",
        ledger_signing_key_b64=priv_b64,  # type: ignore[arg-type]
        ledger_anchor_mirror_path=str(mirror),
    )
    app_db = AppDatabase(settings.app_db_path)
    ledger = SQLiteForensicLedger(settings.ledger_db_path)
    _append_sample(ledger)

    mgr = LedgerAnchorManager(settings, app_db, ledger)
    anchor = mgr.sign_current_head(actor_id="SUP-01:off_1")
    assert anchor.seq_id == 1
    assert anchor.key_id == mgr.key_id
    assert mirror.is_file()
    mirrored = json.loads(mirror.read_text(encoding="utf-8").strip().splitlines()[0])
    assert mirrored["anchor_id"] == anchor.anchor_id

    valid, reason, latest = mgr.verify_latest_anchor()
    assert valid is True
    assert reason == "anchor_verified"
    assert latest is not None and latest.head_hash == anchor.head_hash


def test_anchor_key_rotation_verifies_previous_anchor(tmp_path: Path) -> None:
    priv1, pub1 = _gen_ed25519_seed_b64()
    priv2, _ = _gen_ed25519_seed_b64()
    settings1 = Settings(
        storage_root=tmp_path,
        execution_mode="demo",
        auth_mode="optional",
        mcp_transport="in_process",
        ledger_signing_key_b64=priv1,  # type: ignore[arg-type]
    )
    app_db = AppDatabase(settings1.app_db_path)
    ledger = SQLiteForensicLedger(settings1.ledger_db_path)
    _append_sample(ledger)
    mgr1 = LedgerAnchorManager(settings1, app_db, ledger)
    old_anchor = mgr1.sign_current_head(actor_id="SUP-01")

    # Rotate to key 2 with key 1 trusted via keyring.
    keyring_json = json.dumps({mgr1.key_id: pub1})
    settings2 = Settings(
        storage_root=tmp_path,
        execution_mode="demo",
        auth_mode="optional",
        mcp_transport="in_process",
        ledger_signing_key_b64=priv2,  # type: ignore[arg-type]
        ledger_public_keyring_json=keyring_json,
    )
    mgr2 = LedgerAnchorManager(settings2, app_db, ledger)
    assert mgr2.key_id != mgr1.key_id
    valid, reason, latest = mgr2.verify_latest_anchor()
    assert valid is True
    assert reason == "anchor_verified"
    assert latest is not None and latest.anchor_id == old_anchor.anchor_id


def test_anchor_detects_tampered_signature_and_full_db_replacement(tmp_path: Path) -> None:
    priv_b64, _ = _gen_ed25519_seed_b64()
    settings = Settings(
        storage_root=tmp_path,
        execution_mode="demo",
        auth_mode="optional",
        mcp_transport="in_process",
        ledger_signing_key_b64=priv_b64,  # type: ignore[arg-type]
    )
    app_db = AppDatabase(settings.app_db_path)
    ledger = SQLiteForensicLedger(settings.ledger_db_path)
    _append_sample(ledger, case_id="CASE-LEGIT")
    mgr = LedgerAnchorManager(settings, app_db, ledger)
    mgr.sign_current_head(actor_id="SUP-01")

    # Simulate attacker deleting ledger.db and rebuilding a fresh fake valid hash chain.
    settings.ledger_db_path.unlink()
    fake_ledger = SQLiteForensicLedger(settings.ledger_db_path)
    _append_sample(fake_ledger, case_id="CASE-FAKE-REPLACEMENT")
    assert fake_ledger.verify_integrity().valid is True

    mgr_after = LedgerAnchorManager(settings, app_db, fake_ledger)
    valid, reason, _ = mgr_after.verify_latest_anchor()
    assert valid is False
    assert "hash_mismatch" in reason

    # Trigger blocks direct in-app UPDATE on ledger_anchors.
    with pytest.raises(sqlite3.IntegrityError, match="append-only"), app_db.session() as conn:
        conn.execute("UPDATE ledger_anchors SET signature_b64 = ?", (base64.b64encode(b"x" * 64).decode(),))

    # Simulate an offline SQLite attacker dropping the trigger to tamper signature directly.
    with app_db.session() as conn:
        conn.execute("DROP TRIGGER IF EXISTS trg_ledger_anchors_no_update")
        conn.execute("UPDATE ledger_anchors SET signature_b64 = ?", (base64.b64encode(b"x" * 64).decode(),))
    valid_sig, reason_sig, _ = mgr_after.verify_latest_anchor()
    assert valid_sig is False
    assert reason_sig == "invalid_ed25519_anchor_signature"


def test_ledger_anchor_api_endpoints_and_verify(tmp_path: Path) -> None:
    priv_b64, _ = _gen_ed25519_seed_b64()
    settings = Settings(
        storage_root=tmp_path,
        execution_mode="demo",
        auth_mode="optional",
        mcp_transport="in_process",
        ledger_signing_key_b64=priv_b64,  # type: ignore[arg-type]
    )
    app = create_app(settings)
    with TestClient(app) as client:
        sign_resp = client.post("/api/v1/ledger/anchors/sign")
        assert sign_resp.status_code == 200
        signed = sign_resp.json()
        assert "anchor" in signed and "public_key_b64" in signed

        list_resp = client.get("/api/v1/ledger/anchors")
        assert list_resp.status_code == 200
        assert list_resp.json()["total"] == 1

        verify_resp = client.get("/api/v1/ledger/verify")
        assert verify_resp.status_code == 200
        body = verify_resp.json()
        assert body["valid"] is True
        assert body["anchor_valid"] is True

        health_resp = client.get("/api/v1/health")
        assert health_resp.status_code == 200
        hb = health_resp.json()
        assert hb["ledger_anchor_valid"] is True
        assert hb["pdf_renderer_active"] in {"weasyprint", "reportlab_fallback"}
        assert hb["ws_fanout_backend"] == "memory"
