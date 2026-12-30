"""REST API request/response DTOs, error envelope, and WebSocket event contract."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from adhiksha.schemas.action import HitlGateRecord
from adhiksha.schemas.enums import CaseStatus, CrimeCategory, ExecutionMode

WSEventType = Literal[
    "case.status_changed",
    "agent.started",
    "agent.thought_summary",
    "agent.completed",
    "tool.started",
    "tool.completed",
    "tool.failed",
    "security.injection_detected",
    "ioc.discovered",
    "hitl.interrupt_required",
    "hitl.resumed",
    "osint.pivot_step",
    "graph.updated",
    "syndicate.matched",
    "action.lead_ranked",
    "report.ready",
    "run.error",
    "run.completed",
    "heartbeat",
]


class ErrorResponse(BaseModel):
    error_code: str
    message: str
    case_id: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)
    trace_id: str


class WSEventEnvelope(BaseModel):
    event_id: str
    seq: int = Field(ge=1)
    case_id: str
    timestamp_utc: str
    type: WSEventType
    agent: str
    payload: dict[str, Any] = Field(default_factory=dict)
    ledger_entry_hash: str | None = None


class SeedIOCInput(BaseModel):
    type: str
    value: str


CasePriority = Literal["critical", "high", "normal", "low"]


class CreateCaseRequest(BaseModel):
    title: str | None = Field(default=None, max_length=200)
    complaint_text: str = Field(default="", max_length=50000)
    seed_url: str | None = Field(default=None, max_length=2048)
    seed_iocs: list[SeedIOCInput] = Field(default_factory=list)
    officer_id: str = Field(default="operator_local", max_length=120)
    investigating_unit: str = Field(default="Cyber Crime Police Station", max_length=200)
    priority: CasePriority = "high"
    auto_run: bool = False


class RunCaseRequest(BaseModel):
    max_pivot_depth: int | None = Field(default=None, ge=1, le=6)
    force_rerun: bool = False


class ResumeHitlRequest(BaseModel):
    gate_name: Literal["osint_approval_gate", "legal_notice_approval_gate"]
    decision: Literal["approve", "approve_partial", "skip"]
    approved_item_ids: list[str] = Field(default_factory=list)
    osint_hop_approval_scope: Literal["depth_0_only", "up_to_max_depth"] = "depth_0_only"
    officer_id: str = Field(min_length=1, max_length=120)
    note: str = Field(default="", max_length=1000)


class ApproveNoticeRequest(BaseModel):
    officer_name: str = Field(min_length=1, max_length=160)
    officer_badge_id: str = Field(min_length=1, max_length=80)
    station_name: str = Field(min_length=1, max_length=200)


class CaseSummaryDTO(BaseModel):
    case_id: str
    title: str
    execution_mode: ExecutionMode
    status: CaseStatus
    crime_category: CrimeCategory
    officer_id: str
    investigating_unit: str = "Cyber Crime Police Station"
    priority: CasePriority = "high"
    primary_syndicate_id: str | None = None
    ioc_count: int = 0
    artifact_count: int = 0
    attribution_score: int | None = None
    pending_hitl_gate: HitlGateRecord | None = None
    archived: bool = False
    created_at_utc: str
    updated_at_utc: str
