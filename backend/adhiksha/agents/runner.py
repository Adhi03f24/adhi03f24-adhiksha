"""Async case runner managing LangGraph execution, SqliteSaver checkpoints, HITL resume, and DB persistence."""

from __future__ import annotations

import asyncio
import datetime as dt
import json
from typing import Any

import aiosqlite
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
from langgraph.types import Command

from adhiksha.agents.mcp_client import MCPToolClient
from adhiksha.agents.workflow import build_investigation_graph
from adhiksha.api.events import EventBus
from adhiksha.config import Settings
from adhiksha.db.database import AppDatabase
from adhiksha.graph.base import GraphStore
from adhiksha.ledger.base import ForensicLedger, sha256_text
from adhiksha.ledger.vault import EvidenceVault
from adhiksha.schemas.action import (
    AttributionHypothesis,
    DataGapItem,
    DraftLegalNotice,
    HitlGateRecord,
    RankedLead,
)
from adhiksha.schemas.analysis import (
    APKAnalysisResult,
    OSINTPivotResult,
    PermissionRiskItem,
    RedirectHop,
    WebAnalysisResult,
)
from adhiksha.schemas.artifacts import EvidenceArtifact, IOCRecord, UntrustedTextWrapper
from adhiksha.schemas.enums import (
    ActorType,
    CaseStatus,
    ConfidenceLevel,
    CrimeCategory,
    EdgeLabel,
    ExecutionMode,
    IOCType,
    LedgerEventType,
    NodeLabel,
    ProviderMode,
)
from adhiksha.schemas.graph import (
    GraphEdge,
    GraphNode,
    GraphResolutionSummary,
    OpsecLink,
    SyndicateCluster,
)
from adhiksha.schemas.ledger import LedgerRef
from adhiksha.schemas.state import InvestigationState

# Explicit least-privilege allowlist for LangGraph SqliteSaver deserialization.
_ALLOWED_CHECKPOINT_TYPES: tuple[type[Any], ...] = (
    ActorType,
    CaseStatus,
    ConfidenceLevel,
    CrimeCategory,
    EdgeLabel,
    ExecutionMode,
    IOCType,
    LedgerEventType,
    NodeLabel,
    ProviderMode,
    EvidenceArtifact,
    UntrustedTextWrapper,
    IOCRecord,
    PermissionRiskItem,
    APKAnalysisResult,
    RedirectHop,
    WebAnalysisResult,
    OSINTPivotResult,
    GraphNode,
    GraphEdge,
    SyndicateCluster,
    OpsecLink,
    GraphResolutionSummary,
    AttributionHypothesis,
    RankedLead,
    DraftLegalNotice,
    DataGapItem,
    HitlGateRecord,
    LedgerRef,
)


def _build_checkpoint_serde() -> JsonPlusSerializer:
    return JsonPlusSerializer(allowed_msgpack_modules=_ALLOWED_CHECKPOINT_TYPES)


class InvestigationRunner:
    """Coordinates case execution, disk checkpointing, Command(resume=...), and cancellation."""

    def __init__(
        self,
        *,
        settings: Settings,
        app_db: AppDatabase,
        graph_store: GraphStore,
        mcp_client: MCPToolClient,
        vault: EvidenceVault,
        ledger: ForensicLedger,
        event_bus: EventBus,
    ) -> None:
        self.settings = settings
        self.app_db = app_db
        self.graph_store = graph_store
        self.mcp_client = mcp_client
        self.vault = vault
        self.ledger = ledger
        self.event_bus = event_bus
        self._active_tasks: dict[str, asyncio.Task[Any]] = {}
        self._case_titles: dict[str, str] = {}

    def _load_initial_state(self, case_id: str, max_pivot_depth: int | None = None) -> tuple[InvestigationState, str]:
        with self.app_db.session() as conn:
            case_row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
            if case_row is None:
                raise KeyError(f"Case not found: {case_id}")
            art_rows = conn.execute(
                "SELECT * FROM artifacts WHERE case_id = ? ORDER BY intake_timestamp_utc ASC",
                (case_id,),
            ).fetchall()
            seed_iocs_rows = conn.execute(
                "SELECT ioc_type, normalized_value FROM iocs WHERE case_id = ? AND discovered_by_agent = 'intake_seed'",
                (case_id,),
            ).fetchall()

        artifacts = [
            EvidenceArtifact(
                artifact_id=str(r["artifact_id"]),
                case_id=str(r["case_id"]),
                filename=str(r["filename"]),
                artifact_type=r["artifact_type"],
                mime_type=str(r["mime_type"]),
                size_bytes=int(r["size_bytes"]),
                sha256=str(r["sha256"]),
                md5=str(r["md5"]),
                sha1=str(r["sha1"]),
                vault_relpath=str(r["vault_relpath"]),
                intake_timestamp_utc=dt.datetime.fromisoformat(str(r["intake_timestamp_utc"])),
                officer_id=str(r["officer_id"]),
                custody_ledger_seq=int(r["custody_ledger_seq"]),
            )
            for r in art_rows
        ]
        title = str(case_row["title"])
        self._case_titles[case_id] = title

        state: InvestigationState = {
            "case_id": case_id,
            "execution_mode": ExecutionMode(str(case_row["execution_mode"])),
            "status": CaseStatus.RUNNING,
            "officer_id": str(case_row["officer_id"]),
            "created_at_utc": str(case_row["created_at_utc"]),
            "raw_complaint_text": str(case_row["raw_complaint_text"]),
            "seed_url": case_row["seed_url"],
            "seed_iocs_input": [
                {"type": str(r["ioc_type"]), "value": str(r["normalized_value"])}
                for r in seed_iocs_rows
            ],
            "crime_category": CrimeCategory(str(case_row["crime_category"])),
            "crime_confidence": ConfidenceLevel(str(case_row["crime_confidence"])),
            "artifacts": artifacts,
            "image_ocr_results": [],
            "untrusted_wrappers": [],
            "iocs": [],
            "pivoted_ioc_ids": [],
            "apk_results": [],
            "web_results": [],
            "osint_results": [],
            "pivot_depth": 0,
            "max_pivot_depth": max_pivot_depth or self.settings.max_pivot_depth,
            "osint_query_count": 0,
            "max_osint_queries": self.settings.max_osint_queries_per_case,
            "approved_osint_ioc_ids": None,
            "osint_hop_approval_scope": None,
            "max_approved_pivot_depth": None,
            "allow_legal_notice_generation": False,
            "pending_hitl_gate": None,
            "hitl_decisions": [],
            "graph_summary": None,
            "hypothesis": None,
            "ranked_leads": [],
            "draft_notices": [],
            "report_json_artifact_id": None,
            "report_pdf_artifact_id": None,
            "report_stix_artifact_id": None,
            "data_gaps": [],
            "ledger_refs": [],
            "step_count": 0,
            "error_message": None,
        }
        return state, title

    def _persist_snapshot(self, case_id: str, values: dict[str, Any], *, is_interrupted: bool) -> None:
        now_utc = dt.datetime.now(dt.UTC).isoformat()
        gs = values.get("graph_summary")
        hyp = values.get("hypothesis")
        status_val = (
            CaseStatus.AWAITING_APPROVAL.value
            if is_interrupted
            else (
                values["status"].value
                if isinstance(values.get("status"), CaseStatus)
                else str(values.get("status", CaseStatus.COMPLETED.value))
            )
        )

        with self.app_db.session() as conn:
            conn.execute(
                """
                UPDATE cases SET
                    status = ?,
                    crime_category = ?,
                    crime_confidence = ?,
                    primary_syndicate_id = ?,
                    attribution_score = ?,
                    updated_at_utc = ?
                WHERE case_id = ?
                """,
                (
                    status_val,
                    (values.get("crime_category") or CrimeCategory.UNKNOWN).value
                    if hasattr(values.get("crime_category"), "value")
                    else str(values.get("crime_category") or "unknown"),
                    (values.get("crime_confidence") or ConfidenceLevel.UNVERIFIED).value
                    if hasattr(values.get("crime_confidence"), "value")
                    else str(values.get("crime_confidence") or "unverified"),
                    gs.primary_syndicate_id if gs else None,
                    hyp.score_0_to_100 if hyp else None,
                    now_utc,
                    case_id,
                ),
            )
            if not is_interrupted:
                conn.execute("UPDATE cases SET pending_hitl_json = NULL WHERE case_id = ?", (case_id,))
            if gs and gs.primary_syndicate_id and gs.linked_case_ids:
                for linked_cid in gs.linked_case_ids:
                    conn.execute(
                        "UPDATE cases SET primary_syndicate_id = ?, updated_at_utc = ? WHERE case_id = ?",
                        (gs.primary_syndicate_id, now_utc, linked_cid),
                    )

        # P1-7: Keep graph Case node status & attribution_score synchronized with relational row.
        try:
            case_node_id = f"case:{case_id}"
            center, _, _ = self.graph_store.get_node_neighborhood(case_node_id)
            if center is not None:
                updated_props = dict(center.properties)
                updated_props["status"] = status_val
                if hyp is not None:
                    updated_props["attribution_score"] = hyp.score_0_to_100
                if gs and gs.primary_syndicate_id:
                    updated_props["primary_syndicate_id"] = gs.primary_syndicate_id
                self.graph_store.upsert_node(
                    center.model_copy(update={"properties": updated_props})
                )
        except Exception as exc:
            import logging

            logging.getLogger(__name__).warning(
                "Failed to sync final Case node status for %s: %s", case_id, exc
            )

        with self.app_db.session() as conn:
            for art in values.get("artifacts", []):
                conn.execute(
                    """
                    INSERT OR IGNORE INTO artifacts (
                        artifact_id, case_id, filename, artifact_type, mime_type,
                        size_bytes, sha256, md5, sha1, vault_relpath,
                        intake_timestamp_utc, officer_id, custody_ledger_seq
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        art.artifact_id,
                        art.case_id,
                        art.filename,
                        art.artifact_type,
                        art.mime_type,
                        art.size_bytes,
                        art.sha256,
                        art.md5,
                        art.sha1,
                        art.vault_relpath,
                        art.intake_timestamp_utc.isoformat(),
                        art.officer_id,
                        art.custody_ledger_seq,
                    ),
                )

            for ioc in values.get("iocs", []):
                conn.execute(
                    """
                    INSERT INTO iocs (
                        case_id, ioc_id, ioc_type, normalized_value, display_value,
                        raw_value_hash, source_artifact_id, source_tool_call_id,
                        discovered_by_agent, pivot_depth, confidence, provider_mode,
                        first_seen_utc, tags_json, metadata_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(case_id, ioc_id) DO UPDATE SET
                        confidence = excluded.confidence,
                        tags_json = excluded.tags_json,
                        metadata_json = excluded.metadata_json
                    """,
                    (
                        case_id,
                        ioc.ioc_id,
                        ioc.ioc_type.value,
                        ioc.normalized_value,
                        ioc.display_value,
                        ioc.raw_value_hash,
                        ioc.source_artifact_id,
                        ioc.source_tool_call_id,
                        ioc.discovered_by_agent,
                        ioc.pivot_depth,
                        ioc.confidence.value,
                        ioc.provider_mode.value,
                        ioc.first_seen_utc.isoformat(),
                        json.dumps(ioc.tags),
                        json.dumps(ioc.metadata, default=str),
                    ),
                )

            fw_events = [
                {
                    "source_id": w.source_id,
                    "tool_call_id": w.tool_call_id,
                    "raw_sha256": w.raw_sha256,
                    "sanitized_text": w.sanitized_text[:1000],
                    "truncated": w.truncated,
                    "original_bytes": w.original_bytes,
                    "injection_flags": w.injection_flags,
                    "redacted_secret_count": w.redacted_secret_count,
                }
                for w in values.get("untrusted_wrappers", [])
            ]
            conn.execute(
                """
                INSERT INTO case_re_reports (
                    case_id, apk_results_json, web_results_json,
                    image_ocr_json, firewall_events_json, updated_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(case_id) DO UPDATE SET
                    apk_results_json = excluded.apk_results_json,
                    web_results_json = excluded.web_results_json,
                    image_ocr_json = excluded.image_ocr_json,
                    firewall_events_json = excluded.firewall_events_json,
                    updated_at_utc = excluded.updated_at_utc
                """,
                (
                    case_id,
                    json.dumps([a.model_dump(mode="json") for a in values.get("apk_results", [])]),
                    json.dumps([w.model_dump(mode="json") for w in values.get("web_results", [])]),
                    json.dumps(values.get("image_ocr_results", []), default=str),
                    json.dumps(fw_events),
                    now_utc,
                ),
            )

            for p in values.get("osint_results", []):
                conn.execute(
                    """
                    INSERT OR REPLACE INTO osint_pivots (
                        pivot_id, case_id, pivot_depth, query_ioc_id, query_ioc_value,
                        adapter_name, tool_name, provider_mode, tool_call_id, summary,
                        discovered_iocs_json, infra_edges_json, raw_evidence_sha256,
                        error_code, duration_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        p.pivot_id,
                        case_id,
                        p.pivot_depth,
                        p.query_ioc_id,
                        p.query_ioc_value,
                        p.adapter_name,
                        p.tool_name,
                        p.provider_mode.value,
                        p.tool_call_id,
                        p.summary,
                        json.dumps(p.discovered_ioc_ids),
                        json.dumps(p.infra_edges, default=str),
                        p.raw_evidence_sha256,
                        p.error_code,
                        p.duration_ms,
                    ),
                )

            if hyp or values.get("ranked_leads") or values.get("data_gaps"):
                conn.execute(
                    """
                    INSERT INTO action_plans (
                        case_id, hypothesis_json, ranked_leads_json, data_gaps_json,
                        report_json_art_id, report_pdf_art_id, report_stix_art_id, updated_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(case_id) DO UPDATE SET
                        hypothesis_json = excluded.hypothesis_json,
                        ranked_leads_json = excluded.ranked_leads_json,
                        data_gaps_json = excluded.data_gaps_json,
                        report_json_art_id = excluded.report_json_art_id,
                        report_pdf_art_id = excluded.report_pdf_art_id,
                        report_stix_art_id = excluded.report_stix_art_id,
                        updated_at_utc = excluded.updated_at_utc
                    """,
                    (
                        case_id,
                        hyp.model_dump_json() if hyp else None,
                        json.dumps([ld.model_dump(mode="json") for ld in values.get("ranked_leads", [])]),
                        json.dumps([g.model_dump(mode="json") for g in values.get("data_gaps", [])]),
                        values.get("report_json_artifact_id"),
                        values.get("report_pdf_artifact_id"),
                        values.get("report_stix_artifact_id"),
                        now_utc,
                    ),
                )

            for ntc in values.get("draft_notices", []):
                conn.execute(
                    """
                    INSERT OR IGNORE INTO draft_notices (
                        notice_id, case_id, authority_type, recipient_category,
                        recipient_placeholder, subject, cited_iocs_json, cited_tools_json,
                        body_markdown, watermark
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ntc.notice_id,
                        ntc.case_id,
                        ntc.authority_type,
                        ntc.recipient_category,
                        ntc.recipient_placeholder,
                        ntc.subject,
                        json.dumps(ntc.cited_iocs),
                        json.dumps(ntc.cited_tool_call_ids),
                        ntc.body_markdown,
                        ntc.watermark,
                    ),
                )

    def _set_status(self, case_id: str, status: CaseStatus) -> None:
        with self.app_db.session() as conn:
            conn.execute(
                "UPDATE cases SET status = ?, updated_at_utc = ? WHERE case_id = ?",
                (status.value, dt.datetime.now(dt.UTC).isoformat(), case_id),
            )
        self.event_bus.publish(
            case_id=case_id,
            event_type="case.status_changed",
            agent="runner",
            payload={"status": status.value},
        )

    def is_running(self, case_id: str) -> bool:
        task = self._active_tasks.get(case_id)
        return task is not None and not task.done()

    async def execute_run(self, case_id: str, *, max_pivot_depth: int | None = None) -> dict[str, Any]:
        """Run the LangGraph workflow synchronously (awaited) until completion or HITL interrupt."""
        self.settings.ensure_storage_dirs()
        initial_state, title = self._load_initial_state(case_id, max_pivot_depth=max_pivot_depth)
        self._case_titles[case_id] = title
        self._set_status(case_id, CaseStatus.RUNNING)
        config = {
            "configurable": {"thread_id": case_id},
            "recursion_limit": self.settings.max_agent_steps,
        }

        try:
            async with aiosqlite.connect(str(self.settings.checkpoints_db_path)) as conn:
                checkpointer = AsyncSqliteSaver(conn, serde=_build_checkpoint_serde())
                await checkpointer.setup()
                graph = build_investigation_graph(
                    settings=self.settings,
                    app_db=self.app_db,
                    graph_store=self.graph_store,
                    mcp_client=self.mcp_client,
                    vault=self.vault,
                    ledger=self.ledger,
                    event_bus=self.event_bus,
                    checkpointer=checkpointer,
                    case_titles=self._case_titles,
                )
                result = await graph.ainvoke(initial_state, config=config)
                snapshot = await graph.aget_state(config)
                is_interrupted = bool(snapshot.next) and "__interrupt__" in result
                self._persist_snapshot(case_id, dict(snapshot.values), is_interrupted=is_interrupted)
                return dict(result)
        except asyncio.CancelledError:
            self._set_status(case_id, CaseStatus.CANCELLED)
            raise
        except Exception as exc:
            self._set_status(case_id, CaseStatus.FAILED)
            self.ledger.append(
                case_id=case_id,
                event_type=LedgerEventType.ERROR,
                actor_type=ActorType.SYSTEM,
                actor_id="runner",
                tool_call_id=f"err_{case_id}",
                input_sha256=sha256_text(case_id),
                output_sha256=sha256_text(str(exc)),
                metadata={"error": str(exc)[:400]},
            )
            self.event_bus.publish(
                case_id=case_id,
                event_type="run.error",
                agent="runner",
                payload={"error": str(exc)},
            )
            raise

    async def execute_resume(self, case_id: str, resume_payload: dict[str, Any]) -> dict[str, Any]:
        """Resume a checkpointed HITL-interrupted case via LangGraph Command(resume=...)."""
        self.settings.ensure_storage_dirs()
        with self.app_db.session() as conn:
            row = conn.execute("SELECT title FROM cases WHERE case_id = ?", (case_id,)).fetchone()
            if row is not None:
                self._case_titles[case_id] = str(row["title"])
        config = {
            "configurable": {"thread_id": case_id},
            "recursion_limit": self.settings.max_agent_steps,
        }
        try:
            async with aiosqlite.connect(str(self.settings.checkpoints_db_path)) as conn:
                checkpointer = AsyncSqliteSaver(conn, serde=_build_checkpoint_serde())
                await checkpointer.setup()
                graph = build_investigation_graph(
                    settings=self.settings,
                    app_db=self.app_db,
                    graph_store=self.graph_store,
                    mcp_client=self.mcp_client,
                    vault=self.vault,
                    ledger=self.ledger,
                    event_bus=self.event_bus,
                    checkpointer=checkpointer,
                    case_titles=self._case_titles,
                )
                result = await graph.ainvoke(Command(resume=resume_payload), config=config)
                snapshot = await graph.aget_state(config)
                is_interrupted = bool(snapshot.next) and "__interrupt__" in result
                self._persist_snapshot(case_id, dict(snapshot.values), is_interrupted=is_interrupted)
                return dict(result)
        except asyncio.CancelledError:
            self._set_status(case_id, CaseStatus.CANCELLED)
            raise
        except Exception as exc:
            self._set_status(case_id, CaseStatus.FAILED)
            self.event_bus.publish(
                case_id=case_id,
                event_type="run.error",
                agent="runner",
                payload={"error": str(exc)},
            )
            raise

    def recover_orphaned_cases(self) -> list[str]:
        """P1-6: Recover cases left in 'running'/'queued' across server restart by marking them 'partial'."""
        recovered: list[str] = []
        now_utc = dt.datetime.now(dt.UTC).isoformat()
        with self.app_db.session() as conn:
            rows = conn.execute(
                "SELECT case_id, status FROM cases WHERE status IN ('running', 'queued') AND archived = 0"
            ).fetchall()
            for r in rows:
                cid = str(r["case_id"])
                if self.is_running(cid):
                    continue
                prev_status = str(r["status"])
                conn.execute(
                    "UPDATE cases SET status = ?, updated_at_utc = ? WHERE case_id = ?",
                    (CaseStatus.PARTIAL.value, now_utc, cid),
                )
                self.ledger.append(
                    case_id=cid,
                    event_type=LedgerEventType.ERROR,
                    actor_type=ActorType.SYSTEM,
                    actor_id="startup_recovery",
                    tool_call_id=f"recover_{cid}",
                    input_sha256=sha256_text(f"{cid}:{prev_status}"),
                    output_sha256=sha256_text(CaseStatus.PARTIAL.value),
                    metadata={
                        "reason": "server_restart_recovery",
                        "previous_status": prev_status,
                        "new_status": CaseStatus.PARTIAL.value,
                    },
                )
                self.event_bus.publish(
                    case_id=cid,
                    event_type="case.status_changed",
                    agent="startup_recovery",
                    payload={
                        "status": CaseStatus.PARTIAL.value,
                        "reason": "server_restart_recovery",
                    },
                )
                recovered.append(cid)
        return recovered

    async def execute_recover_resume(self, case_id: str) -> dict[str, Any]:
        """Resume a 'partial' orphaned case from its latest saved LangGraph checkpoint."""
        self.settings.ensure_storage_dirs()
        with self.app_db.session() as conn:
            row = conn.execute("SELECT title FROM cases WHERE case_id = ?", (case_id,)).fetchone()
            if row is not None:
                self._case_titles[case_id] = str(row["title"])
        self._set_status(case_id, CaseStatus.RUNNING)
        config = {
            "configurable": {"thread_id": case_id},
            "recursion_limit": self.settings.max_agent_steps,
        }
        try:
            async with aiosqlite.connect(str(self.settings.checkpoints_db_path)) as conn:
                checkpointer = AsyncSqliteSaver(conn, serde=_build_checkpoint_serde())
                await checkpointer.setup()
                graph = build_investigation_graph(
                    settings=self.settings,
                    app_db=self.app_db,
                    graph_store=self.graph_store,
                    mcp_client=self.mcp_client,
                    vault=self.vault,
                    ledger=self.ledger,
                    event_bus=self.event_bus,
                    checkpointer=checkpointer,
                    case_titles=self._case_titles,
                )
                snapshot = await graph.aget_state(config)
                if not snapshot or not snapshot.values:
                    return await self.execute_run(case_id)
                result = await graph.ainvoke(None, config=config)
                final_snap = await graph.aget_state(config)
                is_interrupted = bool(final_snap.next) and "__interrupt__" in result
                self._persist_snapshot(case_id, dict(final_snap.values), is_interrupted=is_interrupted)
                return dict(result)
        except Exception as exc:
            self._set_status(case_id, CaseStatus.PARTIAL)
            self.event_bus.publish(
                case_id=case_id,
                event_type="run.error",
                agent="runner",
                payload={"error": str(exc)},
            )
            raise

    def start_background_run(self, case_id: str, *, max_pivot_depth: int | None = None) -> None:
        task = asyncio.create_task(self.execute_run(case_id, max_pivot_depth=max_pivot_depth))
        self._active_tasks[case_id] = task

    def start_background_resume(self, case_id: str, resume_payload: dict[str, Any]) -> None:
        task = asyncio.create_task(self.execute_resume(case_id, resume_payload))
        self._active_tasks[case_id] = task

    def start_background_recover_resume(self, case_id: str) -> None:
        task = asyncio.create_task(self.execute_recover_resume(case_id))
        self._active_tasks[case_id] = task

    def cancel(self, case_id: str) -> bool:
        task = self._active_tasks.get(case_id)
        if task and not task.done():
            task.cancel()
            return True
        self._set_status(case_id, CaseStatus.CANCELLED)
        return True
