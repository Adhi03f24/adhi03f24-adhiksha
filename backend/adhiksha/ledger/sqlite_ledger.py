"""Default SQLite WAL immutable hash-chained forensic audit ledger."""

from __future__ import annotations

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from adhiksha.ledger.base import (
    GENESIS_PREV_HASH,
    ForensicLedger,
    canonical_json,
    compute_entry_hash,
)
from adhiksha.schemas.enums import ActorType, LedgerEventType
from adhiksha.schemas.ledger import LedgerEntry, LedgerVerificationResult
from adhiksha.security.secret_redactor import redact_dict

_LEDGER_DDL = """
CREATE TABLE IF NOT EXISTS audit_ledger (
    seq_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id           TEXT    NOT NULL,
    timestamp_utc     TEXT    NOT NULL,
    event_type        TEXT    NOT NULL,
    actor_type        TEXT    NOT NULL,
    actor_id          TEXT    NOT NULL,
    tool_call_id      TEXT    NOT NULL,
    input_sha256      TEXT    NOT NULL,
    output_sha256     TEXT    NOT NULL,
    artifact_sha256   TEXT,
    metadata_json     TEXT    NOT NULL,
    prev_hash         TEXT    NOT NULL,
    entry_hash        TEXT    NOT NULL UNIQUE
);

CREATE INDEX IF NOT EXISTS idx_ledger_case_id ON audit_ledger(case_id, seq_id);

CREATE TRIGGER IF NOT EXISTS trg_ledger_no_update
BEFORE UPDATE ON audit_ledger
BEGIN
    SELECT RAISE(ABORT, 'audit_ledger is immutable: UPDATE forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_ledger_no_delete
BEFORE DELETE ON audit_ledger
BEGIN
    SELECT RAISE(ABORT, 'audit_ledger is immutable: DELETE forbidden');
END;
"""


class SQLiteForensicLedger(ForensicLedger):
    """Append-only tamper-evident ledger backed by SQLite WAL with abort triggers."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        conn.execute("PRAGMA busy_timeout=15000;")
        return conn

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            conn.executescript(_LEDGER_DDL)
        finally:
            conn.close()

    def append(
        self,
        *,
        case_id: str,
        event_type: LedgerEventType,
        actor_type: ActorType,
        actor_id: str,
        tool_call_id: str,
        input_sha256: str,
        output_sha256: str,
        artifact_sha256: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> LedgerEntry:
        clean_metadata = redact_dict(metadata or {})
        metadata_str = canonical_json(clean_metadata)
        timestamp_utc = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT seq_id, entry_hash FROM audit_ledger ORDER BY seq_id DESC LIMIT 1"
            ).fetchone()
            if row is None:
                seq_id = 1
                prev_hash = GENESIS_PREV_HASH
            else:
                seq_id = int(row["seq_id"]) + 1
                prev_hash = str(row["entry_hash"])

            entry_hash = compute_entry_hash(
                prev_hash=prev_hash,
                seq_id=seq_id,
                timestamp_utc=timestamp_utc,
                case_id=case_id,
                event_type=event_type.value,
                actor_type=actor_type.value,
                actor_id=actor_id,
                tool_call_id=tool_call_id,
                input_sha256=input_sha256,
                output_sha256=output_sha256,
                artifact_sha256=artifact_sha256,
                canonical_metadata_json=metadata_str,
            )

            conn.execute(
                """
                INSERT INTO audit_ledger (
                    seq_id, case_id, timestamp_utc, event_type, actor_type, actor_id,
                    tool_call_id, input_sha256, output_sha256, artifact_sha256,
                    metadata_json, prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    seq_id,
                    case_id,
                    timestamp_utc,
                    event_type.value,
                    actor_type.value,
                    actor_id,
                    tool_call_id,
                    input_sha256,
                    output_sha256,
                    artifact_sha256,
                    metadata_str,
                    prev_hash,
                    entry_hash,
                ),
            )
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

        return LedgerEntry(
            seq_id=seq_id,
            case_id=case_id,
            timestamp_utc=timestamp_utc,
            event_type=event_type,
            actor_type=actor_type,
            actor_id=actor_id,
            tool_call_id=tool_call_id,
            input_sha256=input_sha256,
            output_sha256=output_sha256,
            artifact_sha256=artifact_sha256,
            metadata=clean_metadata,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

    def _row_to_entry(self, row: sqlite3.Row) -> LedgerEntry:
        return LedgerEntry(
            seq_id=int(row["seq_id"]),
            case_id=str(row["case_id"]),
            timestamp_utc=str(row["timestamp_utc"]),
            event_type=LedgerEventType(str(row["event_type"])),
            actor_type=ActorType(str(row["actor_type"])),
            actor_id=str(row["actor_id"]),
            tool_call_id=str(row["tool_call_id"]),
            input_sha256=str(row["input_sha256"]),
            output_sha256=str(row["output_sha256"]),
            artifact_sha256=row["artifact_sha256"],
            metadata=json.loads(str(row["metadata_json"])),
            prev_hash=str(row["prev_hash"]),
            entry_hash=str(row["entry_hash"]),
        )

    def list_entries(
        self,
        case_id: str | None = None,
        *,
        limit: int = 200,
        offset: int = 0,
    ) -> list[LedgerEntry]:
        conn = self._connect()
        try:
            if case_id:
                rows = conn.execute(
                    "SELECT * FROM audit_ledger WHERE case_id = ? ORDER BY seq_id ASC LIMIT ? OFFSET ?",
                    (case_id, limit, offset),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM audit_ledger ORDER BY seq_id ASC LIMIT ? OFFSET ?",
                    (limit, offset),
                ).fetchall()
            return [self._row_to_entry(r) for r in rows]
        finally:
            conn.close()

    def get_head(self) -> tuple[int, str]:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT seq_id, entry_hash FROM audit_ledger ORDER BY seq_id DESC LIMIT 1"
            ).fetchone()
            if row is None:
                return 0, GENESIS_PREV_HASH
            return int(row["seq_id"]), str(row["entry_hash"])
        finally:
            conn.close()

    def get_entry_by_seq(self, seq_id: int) -> LedgerEntry | None:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT * FROM audit_ledger WHERE seq_id = ?",
                (seq_id,),
            ).fetchone()
            return self._row_to_entry(row) if row is not None else None
        finally:
            conn.close()

    def verify_integrity(self, case_id: str | None = None) -> LedgerVerificationResult:
        """Always verifies the unbroken global chain (filtering count summary if case_id given)."""
        conn = self._connect()
        try:
            rows = conn.execute("SELECT * FROM audit_ledger ORDER BY seq_id ASC").fetchall()
        finally:
            conn.close()

        expected_prev = GENESIS_PREV_HASH
        expected_seq = 1
        checked = 0
        head_hash = GENESIS_PREV_HASH

        for row in rows:
            seq_id = int(row["seq_id"])
            if seq_id != expected_seq:
                return LedgerVerificationResult(
                    valid=False,
                    checked_entries=checked,
                    head_hash=head_hash,
                    first_tampered_seq=seq_id,
                    reason=f"Sequence gap detected: expected {expected_seq}, found {seq_id}",
                )

            actual_prev = str(row["prev_hash"])
            if actual_prev != expected_prev:
                return LedgerVerificationResult(
                    valid=False,
                    checked_entries=checked,
                    head_hash=head_hash,
                    first_tampered_seq=seq_id,
                    reason=f"Broken prev_hash link at seq_id={seq_id}",
                )

            recomputed = compute_entry_hash(
                prev_hash=actual_prev,
                seq_id=seq_id,
                timestamp_utc=str(row["timestamp_utc"]),
                case_id=str(row["case_id"]),
                event_type=str(row["event_type"]),
                actor_type=str(row["actor_type"]),
                actor_id=str(row["actor_id"]),
                tool_call_id=str(row["tool_call_id"]),
                input_sha256=str(row["input_sha256"]),
                output_sha256=str(row["output_sha256"]),
                artifact_sha256=row["artifact_sha256"],
                canonical_metadata_json=str(row["metadata_json"]),
            )
            actual_hash = str(row["entry_hash"])
            if recomputed != actual_hash:
                return LedgerVerificationResult(
                    valid=False,
                    checked_entries=checked,
                    head_hash=head_hash,
                    first_tampered_seq=seq_id,
                    reason=f"Hash mismatch at seq_id={seq_id}: row payload was modified",
                )

            expected_prev = actual_hash
            head_hash = actual_hash
            expected_seq += 1
            if case_id is None or str(row["case_id"]) == case_id:
                checked += 1

        return LedgerVerificationResult(
            valid=True,
            checked_entries=checked,
            head_hash=head_hash,
            first_tampered_seq=None,
            reason=None,
        )
