"""LangGraph InvestigationState TypedDict and deterministic merge reducers."""

from __future__ import annotations

from typing import Annotated, Any, TypedDict

from adhiksha.schemas.action import (
    AttributionHypothesis,
    DataGapItem,
    DraftLegalNotice,
    HitlGateRecord,
    RankedLead,
)
from adhiksha.schemas.analysis import APKAnalysisResult, OSINTPivotResult, WebAnalysisResult
from adhiksha.schemas.artifacts import EvidenceArtifact, IOCRecord, UntrustedTextWrapper
from adhiksha.schemas.enums import CaseStatus, ConfidenceLevel, CrimeCategory, ExecutionMode
from adhiksha.schemas.graph import GraphResolutionSummary
from adhiksha.schemas.ledger import LedgerRef

_CONFIDENCE_RANK: dict[ConfidenceLevel, int] = {
    ConfidenceLevel.UNVERIFIED: 0,
    ConfidenceLevel.MEDIUM: 1,
    ConfidenceLevel.HIGH: 2,
    ConfidenceLevel.CONFIRMED: 3,
}


def append_by_artifact_id(
    existing: list[EvidenceArtifact], new: list[EvidenceArtifact]
) -> list[EvidenceArtifact]:
    by_id = {item.artifact_id: item for item in existing}
    for item in new:
        by_id.setdefault(item.artifact_id, item)
    return list(by_id.values())


def append_unique_str(existing: list[str], new: list[str]) -> list[str]:
    seen = set(existing)
    merged = list(existing)
    for item in new:
        if item not in seen:
            seen.add(item)
            merged.append(item)
    return merged


def merge_iocs_by_id(existing: list[IOCRecord], new: list[IOCRecord]) -> list[IOCRecord]:
    by_id = {item.ioc_id: item.model_copy(deep=True) for item in existing}
    for item in new:
        if item.ioc_id not in by_id:
            by_id[item.ioc_id] = item.model_copy(deep=True)
            continue
        cur = by_id[item.ioc_id]
        if _CONFIDENCE_RANK[item.confidence] > _CONFIDENCE_RANK[cur.confidence]:
            cur.confidence = item.confidence
        merged_tags = append_unique_str(cur.tags, item.tags)
        cur.tags = merged_tags
        cur.metadata = {**cur.metadata, **item.metadata}
        cur.pivot_depth = min(cur.pivot_depth, item.pivot_depth)
    return list(by_id.values())


def append_by_pivot_id(
    existing: list[OSINTPivotResult], new: list[OSINTPivotResult]
) -> list[OSINTPivotResult]:
    by_id = {item.pivot_id: item for item in existing}
    for item in new:
        by_id[item.pivot_id] = item
    return list(by_id.values())


def append_unique_wrappers(
    existing: list[UntrustedTextWrapper], new: list[UntrustedTextWrapper]
) -> list[UntrustedTextWrapper]:
    seen = {(w.source_id, w.tool_call_id) for w in existing}
    merged = list(existing)
    for item in new:
        key = (item.source_id, item.tool_call_id)
        if key not in seen:
            seen.add(key)
            merged.append(item)
    return merged


def append_unique_gaps(
    existing: list[DataGapItem], new: list[DataGapItem]
) -> list[DataGapItem]:
    seen = {(g.source, g.reason) for g in existing}
    merged = list(existing)
    for item in new:
        key = (item.source, item.reason)
        if key not in seen:
            seen.add(key)
            merged.append(item)
    return merged


def append_unique_hitl(
    existing: list[HitlGateRecord], new: list[HitlGateRecord]
) -> list[HitlGateRecord]:
    by_key = {(h.gate_name, h.requested_at_utc.isoformat()): h for h in existing}
    for item in new:
        by_key[(item.gate_name, item.requested_at_utc.isoformat())] = item
    return list(by_key.values())


def append_ledger_refs(existing: list[LedgerRef], new: list[LedgerRef]) -> list[LedgerRef]:
    seen = {ref.seq_id for ref in existing}
    merged = list(existing)
    for item in new:
        if item.seq_id not in seen:
            seen.add(item.seq_id)
            merged.append(item)
    return merged


class InvestigationState(TypedDict):
    case_id: str
    execution_mode: ExecutionMode
    status: CaseStatus
    officer_id: str
    created_at_utc: str
    raw_complaint_text: str
    seed_url: str | None
    seed_iocs_input: list[dict[str, str]]
    crime_category: CrimeCategory
    crime_confidence: ConfidenceLevel
    artifacts: Annotated[list[EvidenceArtifact], append_by_artifact_id]
    image_ocr_results: list[dict[str, Any]]
    untrusted_wrappers: Annotated[list[UntrustedTextWrapper], append_unique_wrappers]
    iocs: Annotated[list[IOCRecord], merge_iocs_by_id]
    pivoted_ioc_ids: Annotated[list[str], append_unique_str]
    apk_results: list[APKAnalysisResult]
    web_results: list[WebAnalysisResult]
    osint_results: Annotated[list[OSINTPivotResult], append_by_pivot_id]
    pivot_depth: int
    max_pivot_depth: int
    osint_query_count: int
    max_osint_queries: int
    approved_osint_ioc_ids: list[str] | None
    osint_hop_approval_scope: str | None
    max_approved_pivot_depth: int | None
    allow_legal_notice_generation: bool
    pending_hitl_gate: HitlGateRecord | None
    hitl_decisions: Annotated[list[HitlGateRecord], append_unique_hitl]
    graph_summary: GraphResolutionSummary | None
    hypothesis: AttributionHypothesis | None
    ranked_leads: list[RankedLead]
    draft_notices: list[DraftLegalNotice]
    report_json_artifact_id: str | None
    report_pdf_artifact_id: str | None
    report_stix_artifact_id: str | None
    data_gaps: Annotated[list[DataGapItem], append_unique_gaps]
    ledger_refs: Annotated[list[LedgerRef], append_ledger_refs]
    step_count: int
    error_message: str | None
