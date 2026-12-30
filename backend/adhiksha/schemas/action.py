"""Attribution, HITL gates, ranked leads, legal notices, and forensic report schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from adhiksha.schemas.enums import ConfidenceLevel, ProviderMode

DRAFT_NOTICE_WATERMARK = "DRAFT — REQUIRES INVESTIGATING OFFICER APPROVAL"

LegalAuthorityType = Literal[
    "BNSS_94_BANK_KYC",
    "BNSS_94_TSP_CDR",
    "BNSS_94_REGISTRAR",
    "BNSS_94_HOSTING_IP",
    "BNSS_94_INTERMEDIARY_PLATFORM",
    "BNSS_94_EXCHANGE_KYC",
    "I4C_CFCFRMS_LINKAGE",
]


class AttributionHypothesis(BaseModel):
    statement: str
    score_0_to_100: int = Field(ge=0, le=100)
    confidence_level: ConfidenceLevel
    opsec_mistake_summary: str
    supporting_tool_call_ids: list[str] = Field(default_factory=list)
    contradicting_or_gap_notes: list[str] = Field(default_factory=list)
    uses_simulated_evidence: bool = False


class RankedLead(BaseModel):
    rank: int = Field(ge=1)
    target_entity_type: str
    target_value: str
    legal_recipient: str
    legal_basis: str
    expected_unmasking_value: str
    confidence: ConfidenceLevel
    effort_tier: Literal["low_24h", "medium_3_7d", "high_mlat"]
    cited_tool_call_ids: list[str] = Field(default_factory=list)
    rationale: str
    provider_mode: ProviderMode = ProviderMode.LIVE


class DraftLegalNotice(BaseModel):
    notice_id: str
    case_id: str
    authority_type: LegalAuthorityType
    recipient_category: str
    recipient_placeholder: str
    subject: str
    cited_iocs: list[str] = Field(default_factory=list)
    cited_tool_call_ids: list[str] = Field(default_factory=list)
    body_markdown: str
    watermark: str = DRAFT_NOTICE_WATERMARK
    approved_by_officer: str | None = None
    officer_badge_id: str | None = None
    station_name: str | None = None
    approved_at_utc: datetime | None = None


class DataGapItem(BaseModel):
    source: str
    reason: str
    impact: Literal["low", "medium", "high"]
    remediation_hint: str


class HitlGateRecord(BaseModel):
    gate_name: Literal["osint_approval_gate", "legal_notice_approval_gate"]
    status: Literal["pending", "approved", "approved_partial", "skipped"]
    requested_at_utc: datetime
    candidate_items: list[dict[str, Any]] = Field(default_factory=list)
    approved_item_ids: list[str] = Field(default_factory=list)
    pivot_depth: int = 0
    hop_approval_scope: Literal["depth_0_only", "up_to_max_depth"] | None = None
    decided_by_officer: str | None = None
    decided_at_utc: datetime | None = None
    decision_note: str | None = None
    ledger_seq_id: int | None = None
