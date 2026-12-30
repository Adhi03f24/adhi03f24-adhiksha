"""Unit tests for immutable hash-chained audit ledger, triggers, tamper detection, and vault."""

from __future__ import annotations

import sqlite3
import stat
from pathlib import Path

import pytest

from adhiksha.db.database import AppDatabase
from adhiksha.ledger.base import GENESIS_PREV_HASH, sha256_text
from adhiksha.ledger.sqlite_ledger import SQLiteForensicLedger
from adhiksha.ledger.vault import EvidenceVault
from adhiksha.schemas.enums import ActorType, LedgerEventType


def test_ledger_chain_append_and_verify(temp_ledger: SQLiteForensicLedger) -> None:
    e1 = temp_ledger.append(
        case_id="DEMO-2026-001",
        event_type=LedgerEventType.INTAKE,
        actor_type=ActorType.SYSTEM,
        actor_id="intake_agent",
        tool_call_id="tc_001",
        input_sha256=sha256_text("in1"),
        output_sha256=sha256_text("out1"),
        metadata={"bot_token": "bot990000101:DEMO_FAKE_TOKEN_NOT_REAL_0001"},
    )
    e2 = temp_ledger.append(
        case_id="DEMO-2026-001",
        event_type=LedgerEventType.OCR_EXTRACT,
        actor_type=ActorType.AGENT,
        actor_id="intake_agent",
        tool_call_id="tc_002",
        input_sha256=sha256_text("in2"),
        output_sha256=sha256_text("out2"),
    )

    assert e1.seq_id == 1
    assert e1.prev_hash == GENESIS_PREV_HASH
    assert "DEMO_FAKE_TOKEN_NOT_REAL_0001" not in str(e1.metadata)
    assert e2.seq_id == 2
    assert e2.prev_hash == e1.entry_hash

    res = temp_ledger.verify_integrity()
    assert res.valid is True
    assert res.checked_entries == 2
    assert res.head_hash == e2.entry_hash


def test_ledger_triggers_block_update_and_delete(temp_ledger: SQLiteForensicLedger) -> None:
    temp_ledger.append(
        case_id="DEMO-2026-001",
        event_type=LedgerEventType.INTAKE,
        actor_type=ActorType.SYSTEM,
        actor_id="intake_agent",
        tool_call_id="tc_001",
        input_sha256=sha256_text("a"),
        output_sha256=sha256_text("b"),
    )
    conn = sqlite3.connect(str(temp_ledger.db_path))
    try:
        with pytest.raises(sqlite3.IntegrityError, match="UPDATE forbidden"):
            conn.execute("UPDATE audit_ledger SET case_id = 'TAMPERED' WHERE seq_id = 1")
        with pytest.raises(sqlite3.IntegrityError, match="DELETE forbidden"):
            conn.execute("DELETE FROM audit_ledger WHERE seq_id = 1")
    finally:
        conn.close()


def test_ledger_verify_detects_offline_tampering(temp_ledger: SQLiteForensicLedger) -> None:
    for idx in range(3):
        temp_ledger.append(
            case_id="DEMO-2026-001",
            event_type=LedgerEventType.TOOL_CALL,
            actor_type=ActorType.MCP_TOOL,
            actor_id="mcp_apk_re",
            tool_call_id=f"tc_{idx}",
            input_sha256=sha256_text(f"in_{idx}"),
            output_sha256=sha256_text(f"out_{idx}"),
        )

    # Simulate an attacker gaining disk access, dropping the trigger, and modifying row 2.
    conn = sqlite3.connect(str(temp_ledger.db_path))
    try:
        conn.execute("DROP TRIGGER trg_ledger_no_update")
        conn.execute("UPDATE audit_ledger SET actor_id = 'evil_actor' WHERE seq_id = 2")
        conn.commit()
    finally:
        conn.close()

    res = temp_ledger.verify_integrity()
    assert res.valid is False
    assert res.first_tampered_seq == 2
    assert res.reason is not None and "Hash mismatch" in res.reason


def test_evidence_vault_readonly_dedup_and_traversal_block(temp_vault: EvidenceVault) -> None:
    payload = b"SYNTHETIC_EVIDENCE_BYTES"
    b1 = temp_vault.put_bytes(payload)
    b2 = temp_vault.put_bytes(payload)

    assert b1.sha256 == b2.sha256
    assert b1.vault_relpath == b2.vault_relpath
    assert temp_vault.verify_blob(b1.vault_relpath, b1.sha256) is True

    import os

    mode = stat.S_IMODE(b1.absolute_path.stat().st_mode)
    if os.name == "nt":
        assert (mode & 0o222) == 0
    else:
        assert mode == 0o440

    with pytest.raises(ValueError, match="Path traversal"):
        temp_vault.resolve_safe("../../etc/passwd")


def test_app_database_schema_initializes_cleanly(temp_app_db: AppDatabase) -> None:
    with temp_app_db.session() as conn:
        tables = {
            row["name"]
            for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
    expected = {
        "cases",
        "artifacts",
        "iocs",
        "case_events",
        "case_re_reports",
        "osint_pivots",
        "action_plans",
        "draft_notices",
        "hitl_decisions",
        "kg_nodes",
        "kg_edges",
        "kg_clusters",
    }
    assert expected.issubset(tables)
    assert isinstance(temp_app_db.db_path, Path)
