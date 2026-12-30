"""Node 4 — Syndicate & Money-Trail Graph Agent."""

from __future__ import annotations

import datetime as dt
from typing import Any

from adhiksha.api.events import EventBus
from adhiksha.graph.base import GraphStore
from adhiksha.graph.clustering import run_syndicate_clustering
from adhiksha.graph.entity_resolution import resolve_case_entities
from adhiksha.ledger.base import ForensicLedger, sha256_json
from adhiksha.schemas.enums import ActorType, LedgerEventType
from adhiksha.schemas.ledger import LedgerRef
from adhiksha.schemas.state import InvestigationState


async def run_graph_agent(
    state: InvestigationState,
    *,
    graph_store: GraphStore,
    ledger: ForensicLedger,
    event_bus: EventBus,
) -> dict[str, Any]:
    case_id = state["case_id"]
    event_bus.publish(case_id=case_id, event_type="agent.started", agent="graph_agent")

    nodes, edges = resolve_case_entities(
        case_id=case_id,
        crime_category=state["crime_category"],
        status="running",
        created_at_utc=state["created_at_utc"],
        execution_mode=state["execution_mode"],
        summary=state.get("raw_complaint_text", "")[:240],
        iocs=state.get("iocs", []),
        apk_results=state.get("apk_results", []),
        web_results=state.get("web_results", []),
        osint_results=state.get("osint_results", []),
    )
    n_count, e_count = graph_store.upsert_many(nodes, edges)
    summary = run_syndicate_clustering(
        graph_store,
        target_case_id=case_id,
        nodes_upserted=n_count,
        edges_upserted=e_count,
    )

    entry = ledger.append(
        case_id=case_id,
        event_type=LedgerEventType.GRAPH_UPSERT,
        actor_type=ActorType.AGENT,
        actor_id="graph_agent",
        tool_call_id=f"graph_{case_id}",
        input_sha256=sha256_json({"nodes": n_count, "edges": e_count}),
        output_sha256=sha256_json(summary.model_dump(mode="json")),
        metadata={
            "backend_used": summary.backend_used,
            "primary_syndicate_id": summary.primary_syndicate_id,
            "linked_case_ids": summary.linked_case_ids,
            "excluded_supernodes_count": len(summary.excluded_supernodes),
        },
    )
    ref = LedgerRef(
        seq_id=entry.seq_id,
        entry_hash=entry.entry_hash,
        tool_name="graph_agent",
        timestamp_utc=dt.datetime.now(dt.UTC),
    )

    event_bus.publish(
        case_id=case_id,
        event_type="graph.updated",
        agent="graph_agent",
        payload={
            "nodes_upserted": n_count,
            "edges_upserted": e_count,
            "backend_used": summary.backend_used,
        },
        ledger_entry_hash=entry.entry_hash,
    )
    if summary.primary_syndicate_id:
        event_bus.publish(
            case_id=case_id,
            event_type="syndicate.matched",
            agent="graph_agent",
            payload={
                "syndicate_id": summary.primary_syndicate_id,
                "linked_case_ids": summary.linked_case_ids,
                "weakest_opsec": (
                    summary.weakest_opsec_links[0].model_dump(mode="json")
                    if summary.weakest_opsec_links
                    else None
                ),
            },
            ledger_entry_hash=entry.entry_hash,
        )
    event_bus.publish(case_id=case_id, event_type="agent.completed", agent="graph_agent")

    return {
        "graph_summary": summary,
        "ledger_refs": [ref],
        "step_count": state.get("step_count", 0) + 1,
    }
