"""Persistent per-case event bus supporting live WebSocket streaming and ?last_seq= replay."""

from __future__ import annotations

import asyncio
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from adhiksha.api.ws_fanout import EventFanout, InMemoryEventFanout
from adhiksha.db.database import AppDatabase
from adhiksha.schemas.api import WSEventEnvelope, WSEventType
from adhiksha.security.secret_redactor import redact_dict


class EventBus:
    """Persists case events in SQLite (monotonic seq) and fans out via pluggable EventFanout."""

    def __init__(self, app_db: AppDatabase, fanout: EventFanout | None = None) -> None:
        self._db = app_db
        self._fanout: EventFanout = fanout or InMemoryEventFanout()

    @property
    def fanout_backend(self) -> str:
        return self._fanout.backend_name

    def publish(
        self,
        *,
        case_id: str,
        event_type: WSEventType,
        agent: str,
        payload: dict[str, Any] | None = None,
        ledger_entry_hash: str | None = None,
    ) -> WSEventEnvelope:
        clean_payload = redact_dict(payload or {})
        event_id = f"evt_{uuid.uuid4().hex[:16]}"
        timestamp_utc = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

        with self._db.session() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT COALESCE(MAX(seq), 0) AS max_seq FROM case_events WHERE case_id = ?",
                    (case_id,),
                ).fetchone()
                next_seq = int(row["max_seq"]) + 1 if row else 1
                conn.execute(
                    """
                    INSERT INTO case_events (
                        seq, case_id, event_id, timestamp_utc, event_type,
                        agent, payload_json, ledger_entry_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        next_seq,
                        case_id,
                        event_id,
                        timestamp_utc,
                        event_type,
                        agent,
                        json.dumps(clean_payload, sort_keys=True, default=str),
                        ledger_entry_hash,
                    ),
                )
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

        envelope = WSEventEnvelope(
            event_id=event_id,
            seq=next_seq,
            case_id=case_id,
            timestamp_utc=timestamp_utc,
            type=event_type,
            agent=agent,
            payload=clean_payload,
            ledger_entry_hash=ledger_entry_hash,
        )
        self._fanout.dispatch(envelope)
        return envelope

    def replay_since(self, case_id: str, last_seq: int = 0, limit: int = 500) -> list[WSEventEnvelope]:
        with self._db.session() as conn:
            rows = conn.execute(
                """
                SELECT * FROM case_events
                WHERE case_id = ? AND seq > ?
                ORDER BY seq ASC
                LIMIT ?
                """,
                (case_id, max(0, last_seq), limit),
            ).fetchall()
        return [
            WSEventEnvelope(
                event_id=str(r["event_id"]),
                seq=int(r["seq"]),
                case_id=str(r["case_id"]),
                timestamp_utc=str(r["timestamp_utc"]),
                type=r["event_type"],
                agent=str(r["agent"]),
                payload=json.loads(str(r["payload_json"])),
                ledger_entry_hash=r["ledger_entry_hash"],
            )
            for r in rows
        ]

    def subscribe(self, case_id: str) -> asyncio.Queue[WSEventEnvelope]:
        return self._fanout.subscribe(case_id)

    def unsubscribe(self, case_id: str, queue: asyncio.Queue[WSEventEnvelope]) -> None:
        self._fanout.unsubscribe(case_id, queue)
