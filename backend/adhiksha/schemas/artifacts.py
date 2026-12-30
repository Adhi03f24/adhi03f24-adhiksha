"""Artifact, untrusted-wrapper, and IOC schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from adhiksha.schemas.enums import ConfidenceLevel, IOCType, ProviderMode

ArtifactKind = Literal[
    "apk",
    "pdf",
    "complaint_image",
    "url_seed",
    "complaint_text",
    "screenshot",
    "dom_snapshot",
    "egress_log",
    "report_pdf",
    "report_json",
    "report_stix",
]


class EvidenceArtifact(BaseModel):
    artifact_id: str
    case_id: str
    filename: str
    artifact_type: ArtifactKind
    mime_type: str
    size_bytes: int = Field(ge=0)
    sha256: str = Field(min_length=64, max_length=64)
    md5: str = Field(min_length=32, max_length=32)
    sha1: str = Field(min_length=40, max_length=40)
    vault_relpath: str
    intake_timestamp_utc: datetime
    officer_id: str = "system_operator"
    custody_ledger_seq: int = Field(ge=1)


class UntrustedTextWrapper(BaseModel):
    source_id: str
    tool_call_id: str
    raw_sha256: str
    sanitized_text: str
    wrapped_xml: str
    truncated: bool
    original_bytes: int = Field(ge=0)
    injection_flags: list[str] = Field(default_factory=list)
    redacted_secret_count: int = Field(default=0, ge=0)


class IOCRecord(BaseModel):
    ioc_id: str
    ioc_type: IOCType
    normalized_value: str
    display_value: str
    raw_value_hash: str
    source_artifact_id: str | None = None
    source_tool_call_id: str
    discovered_by_agent: str
    pivot_depth: int = Field(default=0, ge=0)
    confidence: ConfidenceLevel
    provider_mode: ProviderMode = ProviderMode.LIVE
    first_seen_utc: datetime
    tags: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
