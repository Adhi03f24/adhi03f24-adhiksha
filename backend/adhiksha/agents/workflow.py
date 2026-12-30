"""LangGraph multi-agent StateGraph with native interrupt() HITL gates & SQLite checkpointing."""

from __future__ import annotations

import datetime as dt
import json
from typing import Any, Literal

from langgraph.graph import END, START, StateGraph
from langgraph.types import interrupt

from adhiksha.agents.action_agent import run_action_agent
from adhiksha.agents.graph_agent import run_graph_agent
from adhiksha.agents.intake_agent import run_intake_agent
from adhiksha.agents.mcp_client import MCPToolClient
from adhiksha.agents.osint_agent import PIVOTABLE_TYPES, run_osint_agent, select_pivotable_iocs
from adhiksha.agents.re_agent import run_re_agent
from adhiksha.api.events import EventBus
from adhiksha.config import Settings
from adhiksha.db.database import AppDatabase
from adhiksha.graph.base import GraphStore
from adhiksha.ledger.base import ForensicLedger, sha256_json
from adhiksha.ledger.vault import EvidenceVault
from adhiksha.schemas.action import HitlGateRecord
from adhiksha.schemas.enums import ActorType, CaseStatus, LedgerEventType
from adhiksha.schemas.ledger import LedgerRef
from adhiksha.schemas.state import InvestigationState


def _has_logged_hitl_pause(app_db: AppDatabase, case_id: str, gate_name: str) -> bool:
    with app_db.session() as conn:
        row = conn.execute(
            "SELECT 1 FROM hitl_decisions WHERE case_id = ? AND gate_name = ? AND status = 'pending' LIMIT 1",
            (case_id, gate_name),
        ).fetchone()
    return row is not None


def _record_pending_hitl(
    app_db: AppDatabase,
    ledger: ForensicLedger,
    event_bus: EventBus,
    *,
    case_id: str,
    gate: HitlGateRecord,
) -> tuple[HitlGateRecord, LedgerRef | None]:
    """Idempotently record HITL_PAUSED on first entry before LangGraph interrupt()."""
    if _has_logged_hitl_pause(app_db, case_id, gate.gate_name):
        return gate, None

    entry = ledger.append(
        case_id=case_id,
        event_type=LedgerEventType.HITL_PAUSED,
        actor_type=ActorType.AGENT,
        actor_id=gate.gate_name,
        tool_call_id=f"hitl_{case_id}_{gate.gate_name}",
        input_sha256=sha256_json(gate.candidate_items),
        output_sha256=sha256_json({"status": "pending", "gate": gate.gate_name}),
        metadata={
            "gate_name": gate.gate_name,
            "candidate_count": len(gate.candidate_items),
        },
    )
    gate = gate.model_copy(update={"ledger_seq_id": entry.seq_id})
    with app_db.session() as conn:
        conn.execute(
            """
            INSERT INTO hitl_decisions (
                case_id, gate_name, status, requested_at_utc, candidate_items_json, ledger_seq_id
            ) VALUES (?, ?, 'pending', ?, ?, ?)
            """,
            (
                case_id,
                gate.gate_name,
                gate.requested_at_utc.isoformat(),
                json.dumps(gate.candidate_items, default=str),
                entry.seq_id,
            ),
        )
        conn.execute(
            "UPDATE cases SET status = ?, pending_hitl_json = ?, updated_at_utc = ? WHERE case_id = ?",
            (
                CaseStatus.AWAITING_APPROVAL.value,
                gate.model_dump_json(),
                dt.datetime.now(dt.UTC).isoformat(),
                case_id,
            ),
        )

    event_bus.publish(
        case_id=case_id,
        event_type="case.status_changed",
        agent=gate.gate_name,
        payload={"status": CaseStatus.AWAITING_APPROVAL.value, "gate_name": gate.gate_name},
        ledger_entry_hash=entry.entry_hash,
    )
    event_bus.publish(
        case_id=case_id,
        event_type="hitl.interrupt_required",
        agent=gate.gate_name,
        payload=gate.model_dump(mode="json"),
        ledger_entry_hash=entry.entry_hash,
    )
    ref = LedgerRef(
        seq_id=entry.seq_id,
        entry_hash=entry.entry_hash,
        tool_name=gate.gate_name,
        timestamp_utc=dt.datetime.now(dt.UTC),
    )
    return gate, ref


def _record_hitl_decision(
    app_db: AppDatabase,
    ledger: ForensicLedger,
    event_bus: EventBus,
    *,
    case_id: str,
    gate: HitlGateRecord,
    decision_payload: dict[str, Any],
) -> tuple[HitlGateRecord, LedgerRef]:
    decision = str(decision_payload.get("decision", "skip"))
    if decision not in {"approve", "approve_partial", "skip"}:
        decision = "skip"
    officer_id = str(decision_payload.get("officer_id", "operator_local"))
    note = str(decision_payload.get("note", ""))
    approved_ids = [str(x) for x in decision_payload.get("approved_item_ids", [])]
    status_val: Literal["approved", "approved_partial", "skipped"] = (
        "approved"
        if decision == "approve"
        else ("approved_partial" if decision == "approve_partial" else "skipped")
    )
    now_utc = dt.datetime.now(dt.UTC)

    entry = ledger.append(
        case_id=case_id,
        event_type=LedgerEventType.HITL_DECISION,
        actor_type=ActorType.OFFICER,
        actor_id=officer_id,
        tool_call_id=f"hitl_dec_{case_id}_{gate.gate_name}",
        input_sha256=sha256_json(gate.candidate_items),
        output_sha256=sha256_json(
            {"decision": decision, "approved_item_ids": approved_ids, "note": note}
        ),
        metadata={
            "gate_name": gate.gate_name,
            "decision": decision,
            "officer_id": officer_id,
            "auth_method": str(decision_payload.get("auth_method", "unspecified")),
            "pivot_depth": gate.pivot_depth,
            "hop_approval_scope": decision_payload.get("osint_hop_approval_scope"),
            "approved_count": len(approved_ids),
            "note": note[:300],
        },
    )
    resolved = gate.model_copy(
        update={
            "status": status_val,
            "approved_item_ids": approved_ids,
            "decided_by_officer": officer_id,
            "decided_at_utc": now_utc,
            "decision_note": note,
            "ledger_seq_id": entry.seq_id,
        }
    )

    with app_db.session() as conn:
        conn.execute(
            "DELETE FROM hitl_decisions WHERE case_id = ? AND gate_name = ? AND status = 'pending'",
            (case_id, gate.gate_name),
        )
        conn.execute(
            """
            INSERT INTO hitl_decisions (
                case_id, gate_name, status, requested_at_utc, candidate_items_json,
                approved_ids_json, decided_by_officer, decided_at_utc, decision_note, ledger_seq_id
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                case_id,
                resolved.gate_name,
                resolved.status,
                resolved.requested_at_utc.isoformat(),
                json.dumps(resolved.candidate_items, default=str),
                json.dumps(resolved.approved_item_ids),
                resolved.decided_by_officer,
                now_utc.isoformat(),
                resolved.decision_note,
                entry.seq_id,
            ),
        )
        conn.execute(
            "UPDATE cases SET status = ?, pending_hitl_json = NULL, updated_at_utc = ? WHERE case_id = ?",
            (CaseStatus.RUNNING.value, now_utc.isoformat(), case_id),
        )

    event_bus.publish(
        case_id=case_id,
        event_type="hitl.resumed",
        agent=gate.gate_name,
        payload={
            "gate_name": gate.gate_name,
            "decision": decision,
            "officer_id": officer_id,
            "approved_item_ids": approved_ids,
        },
        ledger_entry_hash=entry.entry_hash,
    )
    ref = LedgerRef(
        seq_id=entry.seq_id,
        entry_hash=entry.entry_hash,
        tool_name=f"{gate.gate_name}_decision",
        timestamp_utc=now_utc,
    )
    return resolved, ref


def build_investigation_graph(
    *,
    settings: Settings,
    app_db: AppDatabase,
    graph_store: GraphStore,
    mcp_client: MCPToolClient,
    vault: EvidenceVault,
    ledger: ForensicLedger,
    event_bus: EventBus,
    checkpointer: Any,
    case_titles: dict[str, str] | None = None,
) -> Any:
    """Compile the deterministic 5-agent + 2-HITL-gate LangGraph StateGraph."""
    titles = case_titles if case_titles is not None else {}

    def _hitl_active(state: InvestigationState) -> bool:
        if not settings.hitl_enabled:
            return False
        return not (state["execution_mode"].value == "demo" and settings.hitl_auto_approve_demo)

    async def intake_node(state: InvestigationState) -> dict[str, Any]:
        return await run_intake_agent(
            state, settings=settings, vault=vault, ledger=ledger, event_bus=event_bus
        )

    async def re_node(state: InvestigationState) -> dict[str, Any]:
        return await run_re_agent(
            state, settings=settings, mcp_client=mcp_client, vault=vault, event_bus=event_bus
        )

    async def osint_approval_gate(state: InvestigationState) -> dict[str, Any]:
        case_id = state["case_id"]
        depth = state.get("pivot_depth", 0)
        pivoted = set(state.get("pivoted_ioc_ids", []))
        candidates = [
            {
                "id": ioc.ioc_id,
                "ioc_type": ioc.ioc_type.value,
                "value": ioc.display_value,
                "pivot_depth": ioc.pivot_depth,
                "provider_mode": ioc.provider_mode.value,
            }
            for ioc in state.get("iocs", [])
            if ioc.ioc_type in PIVOTABLE_TYPES and ioc.ioc_id not in pivoted
        ]
        if not candidates or not _hitl_active(state):
            return {
                "approved_osint_ioc_ids": [c["id"] for c in candidates],
                "osint_hop_approval_scope": "up_to_max_depth",
                "max_approved_pivot_depth": state.get("max_pivot_depth", settings.max_pivot_depth),
                "pending_hitl_gate": None,
            }

        gate = HitlGateRecord(
            gate_name="osint_approval_gate",
            status="pending",
            requested_at_utc=dt.datetime.now(dt.UTC),
            candidate_items=candidates,
            pivot_depth=depth,
        )
        gate, pause_ref = _record_pending_hitl(app_db, ledger, event_bus, case_id=case_id, gate=gate)
        # Native LangGraph HITL interrupt() — pauses & checkpoints until Command(resume=...).
        prompt_text = (
            "Approve external/active OSINT & government-adapter queries before pivot execution."
            if depth == 0
            else f"Anti-canary follow-up hop gate (depth {depth}): approve newly discovered IOCs before querying."
        )
        resume_payload = interrupt(
            {
                "gate_name": "osint_approval_gate",
                "case_id": case_id,
                "pivot_depth": depth,
                "prompt": prompt_text,
                "candidate_items": candidates,
            }
        )
        decision_dict = resume_payload if isinstance(resume_payload, dict) else {"decision": "skip"}
        raw_scope = str(decision_dict.get("osint_hop_approval_scope", "depth_0_only"))
        hop_scope: Literal["depth_0_only", "up_to_max_depth"] = (
            "up_to_max_depth" if raw_scope == "up_to_max_depth" else "depth_0_only"
        )
        resolved, dec_ref = _record_hitl_decision(
            app_db,
            ledger,
            event_bus,
            case_id=case_id,
            gate=gate.model_copy(update={"hop_approval_scope": hop_scope}),
            decision_payload={**decision_dict, "osint_hop_approval_scope": hop_scope},
        )
        if resolved.status == "skipped":
            approved_ids: list[str] = []
            max_approved_depth: int | None = None
        elif resolved.status == "approved_partial":
            valid_ids = {c["id"] for c in candidates}
            approved_ids = [x for x in resolved.approved_item_ids if x in valid_ids]
            max_approved_depth = (
                state.get("max_pivot_depth", settings.max_pivot_depth)
                if hop_scope == "up_to_max_depth"
                else depth
            )
        else:
            approved_ids = [str(c["id"]) for c in candidates]
            max_approved_depth = (
                state.get("max_pivot_depth", settings.max_pivot_depth)
                if hop_scope == "up_to_max_depth"
                else depth
            )

        refs = [r for r in (pause_ref, dec_ref) if r is not None]
        return {
            "approved_osint_ioc_ids": approved_ids,
            "osint_hop_approval_scope": hop_scope,
            "max_approved_pivot_depth": max_approved_depth,
            "pending_hitl_gate": None,
            "hitl_decisions": [resolved],
            "ledger_refs": refs,
        }

    async def osint_node(state: InvestigationState) -> dict[str, Any]:
        return await run_osint_agent(state, mcp_client=mcp_client, event_bus=event_bus)

    async def graph_node(state: InvestigationState) -> dict[str, Any]:
        return await run_graph_agent(
            state, graph_store=graph_store, ledger=ledger, event_bus=event_bus
        )

    async def legal_notice_approval_gate(state: InvestigationState) -> dict[str, Any]:
        case_id = state["case_id"]
        gs = state.get("graph_summary")
        candidates = [
            {
                "id": link.display_label,
                "node_type": link.node_type,
                "opsec_score": link.opsec_score,
                "jurisdiction_tier": link.jurisdiction_tier,
            }
            for link in (gs.weakest_opsec_links[:8] if gs else [])
        ]
        if not _hitl_active(state):
            return {
                "allow_legal_notice_generation": True,
                "pending_hitl_gate": None,
            }

        gate = HitlGateRecord(
            gate_name="legal_notice_approval_gate",
            status="pending",
            requested_at_utc=dt.datetime.now(dt.UTC),
            candidate_items=candidates,
        )
        gate, pause_ref = _record_pending_hitl(app_db, ledger, event_bus, case_id=case_id, gate=gate)
        # Native LangGraph HITL interrupt() #2 — pauses before generating draft BNSS 94 notices.
        resume_payload = interrupt(
            {
                "gate_name": "legal_notice_approval_gate",
                "case_id": case_id,
                "prompt": "Approve generation of DRAFT Section 94 BNSS data-production notices.",
                "candidate_items": candidates,
            }
        )
        decision_dict = resume_payload if isinstance(resume_payload, dict) else {"decision": "skip"}
        resolved, dec_ref = _record_hitl_decision(
            app_db, ledger, event_bus, case_id=case_id, gate=gate, decision_payload=decision_dict
        )
        allow_notices = resolved.status in {"approved", "approved_partial"}
        refs = [r for r in (pause_ref, dec_ref) if r is not None]
        return {
            "allow_legal_notice_generation": allow_notices,
            "pending_hitl_gate": None,
            "hitl_decisions": [resolved],
            "ledger_refs": refs,
        }

    async def action_node(state: InvestigationState) -> dict[str, Any]:
        case_id = state["case_id"]
        approved_recipients: list[str] | None = None
        for dec in reversed(state.get("hitl_decisions", [])):
            if dec.gate_name == "legal_notice_approval_gate":
                if dec.status == "approved_partial":
                    approved_recipients = list(dec.approved_item_ids)
                break
        return await run_action_agent(
            state,
            settings=settings,
            graph_store=graph_store,
            vault=vault,
            ledger=ledger,
            event_bus=event_bus,
            case_title=titles.get(case_id, case_id),
            approved_notice_recipients=approved_recipients,
        )

    def route_after_intake(state: InvestigationState) -> Literal["re_agent", "osint_approval_gate", "__end__"]:
        if state.get("error_message"):
            return "__end__"
        has_apk = any(a.artifact_type == "apk" for a in state.get("artifacts", []))
        if has_apk or state.get("seed_url"):
            return "re_agent"
        return "osint_approval_gate"

    def route_after_re(state: InvestigationState) -> Literal["osint_approval_gate", "graph_agent"]:
        return "osint_approval_gate" if state.get("iocs") else "graph_agent"

    def route_after_osint_gate(state: InvestigationState) -> Literal["osint_agent", "graph_agent"]:
        approved = state.get("approved_osint_ioc_ids")
        if approved is not None and len(approved) == 0:
            return "graph_agent"
        return "osint_agent"

    def route_osint_pivot_loop(
        state: InvestigationState,
    ) -> Literal["osint_agent", "osint_approval_gate", "graph_agent"]:
        depth = state.get("pivot_depth", 0)
        max_depth = state.get("max_pivot_depth", settings.max_pivot_depth)
        qcount = state.get("osint_query_count", 0)
        max_q = state.get("max_osint_queries", settings.max_osint_queries_per_case)
        if depth >= max_depth or qcount >= max_q:
            return "graph_agent"
        # Check if there are already officer-authorized follow-up IOCs.
        authorized_next = select_pivotable_iocs(state, ignore_approval=False)
        if authorized_next:
            return "osint_agent"
        # P1-1 Anti-canary gate: if newly discovered IOCs await approval and per-hop HITL is active, pause!
        unapproved_next = select_pivotable_iocs(state, ignore_approval=True)
        if unapproved_next and _hitl_active(state) and settings.hitl_require_per_hop:
            # Only re-pause if officer did not explicitly skip Gate #1.
            last_osint_dec = next(
                (d for d in reversed(state.get("hitl_decisions", [])) if d.gate_name == "osint_approval_gate"),
                None,
            )
            if last_osint_dec is not None and last_osint_dec.status == "skipped":
                return "graph_agent"
            return "osint_approval_gate"
        return "graph_agent"

    builder = StateGraph(InvestigationState)
    builder.add_node("intake_agent", intake_node)
    builder.add_node("re_agent", re_node)
    builder.add_node("osint_approval_gate", osint_approval_gate)
    builder.add_node("osint_agent", osint_node)
    builder.add_node("graph_agent", graph_node)
    builder.add_node("legal_notice_approval_gate", legal_notice_approval_gate)
    builder.add_node("action_agent", action_node)

    builder.add_edge(START, "intake_agent")
    builder.add_conditional_edges("intake_agent", route_after_intake)
    builder.add_conditional_edges("re_agent", route_after_re)
    builder.add_conditional_edges("osint_approval_gate", route_after_osint_gate)
    builder.add_conditional_edges("osint_agent", route_osint_pivot_loop)
    builder.add_edge("graph_agent", "legal_notice_approval_gate")
    builder.add_edge("legal_notice_approval_gate", "action_agent")
    builder.add_edge("action_agent", END)

    return builder.compile(checkpointer=checkpointer)
