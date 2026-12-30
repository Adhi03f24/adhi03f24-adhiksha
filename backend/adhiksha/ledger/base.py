"""Abstract ForensicLedger interface and canonical hash-chain calculation helper."""

from __future__ import annotations

import hashlib
import json
from abc import ABC, abstractmethod
from typing import Any

from adhiksha.schemas.enums import ActorType, LedgerEventType
from adhiksha.schemas.ledger import LedgerEntry, LedgerVerificationResult

GENESIS_PREV_HASH = "0" * 64


def canonical_json(data: dict[str, Any]) -> str:
    """Serialize mapping deterministically for forensic SHA-256 hashing."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sha256_json(data: Any) -> str:
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)
    return sha256_text(encoded)


def compute_entry_hash(
    *,
    prev_hash: str,
    seq_id: int,
    timestamp_utc: str,
    case_id: str,
    event_type: str,
    actor_type: str,
    actor_id: str,
    tool_call_id: str,
    input_sha256: str,
    output_sha256: str,
    artifact_sha256: str | None,
    canonical_metadata_json: str,
) -> str:
    """Compute exact SHA-256 chain hash specified in plan.md Section 10.1."""
    canonical = (
        f"{prev_hash}|{seq_id}|{timestamp_utc}|{case_id}|{event_type}|"
        f"{actor_type}|{actor_id}|{tool_call_id}|{input_sha256}|{output_sha256}|"
        f"{artifact_sha256 or ''}|{canonical_metadata_json}"
    )
    return sha256_text(canonical)


class ForensicLedger(ABC):
    """Append-only, hash-chained forensic audit ledger contract."""

    @abstractmethod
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
        """Append an immutable entry linked to the previous entry hash."""

    @abstractmethod
    def list_entries(
        self,
        case_id: str | None = None,
        *,
        limit: int = 200,
        offset: int = 0,
    ) -> list[LedgerEntry]:
        """Return ledger entries ordered by ascending seq_id."""

    @abstractmethod
    def get_head(self) -> tuple[int, str]:
        """Return (latest_seq_id, head_entry_hash); (0, GENESIS_PREV_HASH) when empty."""

    @abstractmethod
    def get_entry_by_seq(self, seq_id: int) -> LedgerEntry | None:
        """Return a single ledger entry by primary key seq_id in O(1) time."""

    @abstractmethod
    def verify_integrity(self, case_id: str | None = None) -> LedgerVerificationResult:
        """Recompute the full hash chain from genesis and report any tampering."""
