"""Immutable forensic audit ledger schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from adhiksha.schemas.enums import ActorType, LedgerEventType


class LedgerEntry(BaseModel):
    seq_id: int = Field(ge=1)
    case_id: str
    timestamp_utc: str
    event_type: LedgerEventType
    actor_type: ActorType
    actor_id: str
    tool_call_id: str
    input_sha256: str = Field(min_length=64, max_length=64)
    output_sha256: str = Field(min_length=64, max_length=64)
    artifact_sha256: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str = Field(min_length=64, max_length=64)
    entry_hash: str = Field(min_length=64, max_length=64)


class LedgerRef(BaseModel):
    seq_id: int = Field(ge=1)
    entry_hash: str = Field(min_length=64, max_length=64)
    tool_name: str
    timestamp_utc: datetime


class LedgerVerificationResult(BaseModel):
    valid: bool
    checked_entries: int = Field(ge=0)
    head_hash: str
    first_tampered_seq: int | None = None
    reason: str | None = None
