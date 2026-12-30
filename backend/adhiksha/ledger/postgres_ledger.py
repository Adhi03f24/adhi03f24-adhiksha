"""Optional PostgreSQL hash-chained immutable forensic ledger backend."""

from __future__ import annotations

import importlib
import json
from datetime import UTC, datetime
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

POSTGRES_LEDGER_DDL = """
CREATE TABLE IF NOT EXISTS audit_ledger (
    seq_id            BIGINT  PRIMARY KEY,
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

CREATE OR REPLACE FUNCTION forbid_ledger_mutation() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'audit_ledger is immutable: % forbidden', TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_ledger_immutable ON audit_ledger;
CREATE TRIGGER trg_ledger_immutable
BEFORE UPDATE OR DELETE ON audit_ledger
FOR EACH ROW EXECUTE FUNCTION forbid_ledger_mutation();
"""

_ADVISORY_LOCK_KEY = 42420094  # Dedicated lock ID for linear chain serialization.


class PostgresForensicLedger(ForensicLedger):
    """PostgreSQL implementation of ForensicLedger using advisory locks for strict chain order."""

    def __init__(self, dsn: str) -> None:
        self.dsn = dsn
        try:
            self._psycopg = importlib.import_module("psycopg")
        except ImportError as exc:
            raise RuntimeError(
                "psycopg is required for LEDGER_BACKEND=postgres. Install with: uv pip install -e '.[postgres]'"
            ) from exc
        with self._psycopg.connect(self.dsn) as conn:
            conn.execute(POSTGRES_LEDGER_DDL)
            conn.commit()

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

        with self._psycopg.connect(self.dsn) as conn:
            conn.execute("SELECT pg_advisory_xact_lock(%s)", (_ADVISORY_LOCK_KEY,))
            row = conn.execute(
                "SELECT seq_id, entry_hash FROM audit_ledger ORDER BY seq_id DESC LIMIT 1"
            ).fetchone()
            if row is None:
                seq_id, prev_hash = 1, GENESIS_PREV_HASH
            else:
                seq_id, prev_hash = int(row[0]) + 1, str(row[1])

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
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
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
            conn.commit()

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

    def list_entries(
        self,
        case_id: str | None = None,
        *,
        limit: int = 200,
        offset: int = 0,
    ) -> list[LedgerEntry]:
        with self._psycopg.connect(self.dsn) as conn:
            if case_id:
                rows = conn.execute(
                    "SELECT seq_id, case_id, timestamp_utc, event_type, actor_type, actor_id, "
                    "tool_call_id, input_sha256, output_sha256, artifact_sha256, metadata_json, "
                    "prev_hash, entry_hash FROM audit_ledger WHERE case_id = %s "
                    "ORDER BY seq_id ASC LIMIT %s OFFSET %s",
                    (case_id, limit, offset),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT seq_id, case_id, timestamp_utc, event_type, actor_type, actor_id, "
                    "tool_call_id, input_sha256, output_sha256, artifact_sha256, metadata_json, "
                    "prev_hash, entry_hash FROM audit_ledger ORDER BY seq_id ASC LIMIT %s OFFSET %s",
                    (limit, offset),
                ).fetchall()
        return [
            LedgerEntry(
                seq_id=int(r[0]),
                case_id=str(r[1]),
                timestamp_utc=str(r[2]),
                event_type=LedgerEventType(str(r[3])),
                actor_type=ActorType(str(r[4])),
                actor_id=str(r[5]),
                tool_call_id=str(r[6]),
                input_sha256=str(r[7]),
                output_sha256=str(r[8]),
                artifact_sha256=r[9],
                metadata=json.loads(str(r[10])),
                prev_hash=str(r[11]),
                entry_hash=str(r[12]),
            )
            for r in rows
        ]

    def get_head(self) -> tuple[int, str]:
        with self._psycopg.connect(self.dsn) as conn:
            row = conn.execute(
                "SELECT seq_id, entry_hash FROM audit_ledger ORDER BY seq_id DESC LIMIT 1"
            ).fetchone()
        if row is None:
            return 0, GENESIS_PREV_HASH
        return int(row[0]), str(row[1])

    def get_entry_by_seq(self, seq_id: int) -> LedgerEntry | None:
        with self._psycopg.connect(self.dsn) as conn:
            r = conn.execute(
                "SELECT seq_id, case_id, timestamp_utc, event_type, actor_type, actor_id, "
                "tool_call_id, input_sha256, output_sha256, artifact_sha256, metadata_json, "
                "prev_hash, entry_hash FROM audit_ledger WHERE seq_id = %s",
                (seq_id,),
            ).fetchone()
        if r is None:
            return None
        return LedgerEntry(
            seq_id=int(r[0]),
            case_id=str(r[1]),
            timestamp_utc=str(r[2]),
            event_type=LedgerEventType(str(r[3])),
            actor_type=ActorType(str(r[4])),
            actor_id=str(r[5]),
            tool_call_id=str(r[6]),
            input_sha256=str(r[7]),
            output_sha256=str(r[8]),
            artifact_sha256=r[9],
            metadata=json.loads(str(r[10])),
            prev_hash=str(r[11]),
            entry_hash=str(r[12]),
        )

    def verify_integrity(self, case_id: str | None = None) -> LedgerVerificationResult:
        with self._psycopg.connect(self.dsn) as conn:
            rows = conn.execute(
                "SELECT seq_id, case_id, timestamp_utc, event_type, actor_type, actor_id, "
                "tool_call_id, input_sha256, output_sha256, artifact_sha256, metadata_json, "
                "prev_hash, entry_hash FROM audit_ledger ORDER BY seq_id ASC"
            ).fetchall()

        expected_prev = GENESIS_PREV_HASH
        expected_seq = 1
        checked = 0
        head_hash = GENESIS_PREV_HASH
        for r in rows:
            seq_id = int(r[0])
            if seq_id != expected_seq or str(r[11]) != expected_prev:
                return LedgerVerificationResult(
                    valid=False,
                    checked_entries=checked,
                    head_hash=head_hash,
                    first_tampered_seq=seq_id,
                    reason=f"Chain linkage broken at seq_id={seq_id}",
                )
            recomputed = compute_entry_hash(
                prev_hash=str(r[11]),
                seq_id=seq_id,
                timestamp_utc=str(r[2]),
                case_id=str(r[1]),
                event_type=str(r[3]),
                actor_type=str(r[4]),
                actor_id=str(r[5]),
                tool_call_id=str(r[6]),
                input_sha256=str(r[7]),
                output_sha256=str(r[8]),
                artifact_sha256=r[9],
                canonical_metadata_json=str(r[10]),
            )
            if recomputed != str(r[12]):
                return LedgerVerificationResult(
                    valid=False,
                    checked_entries=checked,
                    head_hash=head_hash,
                    first_tampered_seq=seq_id,
                    reason=f"Hash mismatch at seq_id={seq_id}",
                )
            expected_prev = str(r[12])
            head_hash = str(r[12])
            expected_seq += 1
            if case_id is None or str(r[1]) == case_id:
                checked += 1

        return LedgerVerificationResult(
            valid=True,
            checked_entries=checked,
            head_hash=head_hash,
        )
