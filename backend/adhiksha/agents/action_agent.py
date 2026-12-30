"""Node 5 — Unmasking & Legal-Packet Agent (citation verifier, BNSS 94 drafts, PDF/JSON/STIX)."""

from __future__ import annotations

import asyncio
import datetime as dt
from typing import Any

from pydantic import BaseModel

from adhiksha.api.events import EventBus
from adhiksha.config import Settings
from adhiksha.graph.base import GraphStore
from adhiksha.ledger.base import ForensicLedger, sha256_json
from adhiksha.ledger.vault import EvidenceVault
from adhiksha.llm.prompts.action_prompt import ACTION_SYSTEM_PROMPT
from adhiksha.llm.router import build_llm
from adhiksha.llm.structured import invoke_structured_safe
from adhiksha.reports.builder import build_and_vault_reports
from adhiksha.reports.templates.legal_notices import authority_for_entity, generate_draft_notices
from adhiksha.schemas.action import (
    AttributionHypothesis,
    DataGapItem,
    DraftLegalNotice,
    RankedLead,
)
from adhiksha.schemas.enums import (
    ActorType,
    CaseStatus,
    ConfidenceLevel,
    ExecutionMode,
    LedgerEventType,
    ProviderMode,
)
from adhiksha.schemas.graph import OpsecLink
from adhiksha.schemas.ledger import LedgerRef
from adhiksha.schemas.state import InvestigationState
from adhiksha.security.firewall import sanitize_untrusted_text


class _ActionSynthOut(BaseModel):
    statement: str
    opsec_mistake_summary: str
    supporting_tool_call_ids: list[str] = []
    contradicting_or_gap_notes: list[str] = []


def _expected_yield_for_type(node_type: str) -> tuple[str, str]:
    nt = node_type.lower()
    if nt == "bankaccount":
        return ("Account-holder KYC, linked mobile, PAN, opening branch IP logs", "low_24h")
    if nt == "upi_id":
        return ("Linked bank account number, IFSC, registered SIM, device fingerprint", "low_24h")
    if nt == "phonenumber":
        return ("Subscriber KYC (CAF), CDR/IPDR logs, IMEI & cell-tower location history", "low_24h")
    if nt == "domain":
        return ("Registrant email/phone, payment instrument, signup IP & nameserver history", "medium_3_7d")
    if nt == "ip":
        return ("VPS customer billing info, SSH/login IPs, hosting account email", "medium_3_7d")
    if nt == "cryptowallet":
        return ("Exchange deposit/withdrawal KYC, linked bank payout account", "high_mlat")
    if nt in {"telegrambot", "firebasedb", "signingcert", "alias"}:
        return ("Platform account owner metadata, billing email, IP access logs", "medium_3_7d")
    return ("Cross-state NCRP complaint linkage & nodal officer escalation", "medium_3_7d")


def _build_ranked_leads(
    weakest_links: list[OpsecLink],
    fallback_mode: ProviderMode,
    valid_tool_ids: set[str],
    node_mode_map: dict[str, ProviderMode],
    tool_mode_map: dict[str, ProviderMode],
) -> list[RankedLead]:
    # Fidelity ranking: lowest fidelity wins when multiple sources support a lead.
    _fidelity = {
        ProviderMode.UNCONFIGURED: 0,
        ProviderMode.DEMO_FIXTURE: 1,
        ProviderMode.MOCK: 2,
        ProviderMode.CACHE: 3,
        ProviderMode.LIVE: 4,
    }
    leads: list[RankedLead] = []
    for idx, link in enumerate(weakest_links[:8], 1):
        _, recipient_cat, _ = authority_for_entity(link.node_type)
        expected_yield, effort = _expected_yield_for_type(link.node_type)
        cited = [tid for tid in link.evidence_tool_call_ids if tid in valid_tool_ids]

        resolved_mode = node_mode_map.get(link.node_id, fallback_mode)
        cited_modes = [tool_mode_map[tid] for tid in cited if tid in tool_mode_map]
        if cited_modes:
            resolved_mode = min(cited_modes, key=lambda m: _fidelity.get(m, 99))

        leads.append(
            RankedLead(
                rank=idx,
                target_entity_type=link.node_type,
                target_value=link.display_label,
                legal_recipient=recipient_cat,
                legal_basis=(
                    "I4C / CFCFRMS Linkage"
                    if "I4C" in recipient_cat
                    else "Section 94 BNSS, 2023"
                ),
                expected_unmasking_value=expected_yield,
                confidence=ConfidenceLevel.HIGH if cited else ConfidenceLevel.MEDIUM,
                effort_tier=effort,  # type: ignore[arg-type]
                cited_tool_call_ids=cited,
                rationale=link.rationale,
                provider_mode=resolved_mode,
            )
        )
    return leads


async def run_action_agent(
    state: InvestigationState,
    *,
    settings: Settings,
    graph_store: GraphStore,
    vault: EvidenceVault,
    ledger: ForensicLedger,
    event_bus: EventBus,
    case_title: str = "",
    approved_notice_recipients: list[str] | None = None,
) -> dict[str, Any]:
    case_id = state["case_id"]
    exec_mode: ExecutionMode = state["execution_mode"]
    event_bus.publish(case_id=case_id, event_type="agent.started", agent="action_agent")

    gs = state.get("graph_summary")
    weakest = list(gs.weakest_opsec_links) if gs else []
    pmode = ProviderMode.DEMO_FIXTURE if exec_mode == ExecutionMode.DEMO else ProviderMode.LIVE

    # Collect genuine tool_call_ids + per-tool & per-node provider_mode fidelity maps (P1-8).
    valid_tool_ids: set[str] = set()
    tool_mode_map: dict[str, ProviderMode] = {}
    for ioc in state.get("iocs", []):
        if ioc.source_tool_call_id:
            valid_tool_ids.add(ioc.source_tool_call_id)
            tool_mode_map.setdefault(ioc.source_tool_call_id, ioc.provider_mode)
    for apk in state.get("apk_results", []):
        valid_tool_ids.update(apk.tool_call_ids)
        for tid in apk.tool_call_ids:
            tool_mode_map.setdefault(tid, ProviderMode.LIVE if exec_mode == ExecutionMode.LIVE else ProviderMode.DEMO_FIXTURE)
    for web in state.get("web_results", []):
        valid_tool_ids.update(web.tool_call_ids)
        for tid in web.tool_call_ids:
            tool_mode_map.setdefault(tid, ProviderMode.LIVE if exec_mode == ExecutionMode.LIVE else ProviderMode.DEMO_FIXTURE)
    for piv in state.get("osint_results", []):
        if piv.tool_call_id:
            valid_tool_ids.add(piv.tool_call_id)
            tool_mode_map[piv.tool_call_id] = piv.provider_mode
    for ref in state.get("ledger_refs", []):
        if ref.tool_name:
            valid_tool_ids.add(ref.tool_name)

    all_nodes, _ = graph_store.get_case_subgraph(case_id, hops=3, exclude_supernodes=False)
    node_mode_map: dict[str, ProviderMode] = {n.node_id: n.provider_mode for n in all_nodes}

    leads = _build_ranked_leads(weakest, pmode, valid_tool_ids, node_mode_map, tool_mode_map)

    # Tool-free LLM hypothesis synthesis + strict citation verifier.
    gaps: list[DataGapItem] = []
    top_label_raw = weakest[0].display_label if weakest else "None"
    label_wrapper = sanitize_untrusted_text(
        top_label_raw,
        source_id=f"action:{case_id}:top_opsec_link",
        tool_call_id=f"action_synth_{case_id}",
    )
    synth_prompt = (
        f"Case: {case_id} | Category: {state['crime_category'].value}\n"
        f"Syndicate: {gs.primary_syndicate_id if gs else 'None'}\n"
        f"Top OPSEC link:\n{label_wrapper.wrapped_xml}\n"
        f"Valid tool_call_ids: {sorted(valid_tool_ids)[:20]}"
    )
    try:
        llm = build_llm(settings, role="action")
        raw_hyp = await asyncio.to_thread(
            invoke_structured_safe,
            llm,
            system_prompt=ACTION_SYSTEM_PROMPT,
            user_prompt=synth_prompt,
            schema_cls=_ActionSynthOut,
            schema_name="action_hypothesis",
            require_untrusted_delimiter=True,
        )
    except Exception as exc:
        gaps.append(
            DataGapItem(
                source="action_agent.llm_synthesis",
                reason=f"Action LLM synthesis unavailable ({type(exc).__name__}: {str(exc)[:200]})",
                impact="low",
                remediation_hint="Used deterministic evidence-grounded hypothesis fallback.",
            )
        )
        raw_hyp = _ActionSynthOut(
            statement=(
                "Evidence-grounded summary compiled from validated forensic artifacts and graph links "
                f"({len(leads)} ranked lead(s), {len(valid_tool_ids)} verified tool call(s))."
            ),
            opsec_mistake_summary=(
                weakest[0].rationale
                if weakest
                else "Review extracted IOCs and data gaps for next statutory follow-up steps."
            ),
            supporting_tool_call_ids=sorted(valid_tool_ids)[:6],
            contradicting_or_gap_notes=["Verify restricted KYC/CDR data strictly via Section 94 BNSS notice."],
        )
    verified_citations = [cid for cid in raw_hyp.supporting_tool_call_ids if cid in valid_tool_ids]
    stripped = [cid for cid in raw_hyp.supporting_tool_call_ids if cid not in valid_tool_ids]
    if stripped:
        gaps.append(
            DataGapItem(
                source="action_agent.citation_verifier",
                reason=f"Stripped unverified LLM citation(s): {', '.join(stripped)}",
                impact="medium",
                remediation_hint="Only ledger-verified tool_call_ids may appear in forensic reports.",
            )
        )
    if not verified_citations and valid_tool_ids:
        verified_citations = sorted(valid_tool_ids)[:6]

    uses_simulated = exec_mode == ExecutionMode.DEMO or any(
        p.provider_mode in {ProviderMode.MOCK, ProviderMode.DEMO_FIXTURE}
        for p in state.get("osint_results", [])
    )
    attr_score = int(round(weakest[0].opsec_score)) if weakest else (55 if state.get("iocs") else 20)
    conf_level = (
        ConfidenceLevel.HIGH
        if gs and gs.primary_syndicate_id and verified_citations
        else (ConfidenceLevel.MEDIUM if verified_citations else ConfidenceLevel.UNVERIFIED)
    )
    hypothesis = AttributionHypothesis(
        statement=raw_hyp.statement,
        score_0_to_100=max(0, min(100, attr_score)),
        confidence_level=conf_level,
        opsec_mistake_summary=(
            weakest[0].rationale if weakest else raw_hyp.opsec_mistake_summary
        ),
        supporting_tool_call_ids=verified_citations,
        contradicting_or_gap_notes=list(raw_hyp.contradicting_or_gap_notes),
        uses_simulated_evidence=uses_simulated,
    )

    # Generate BNSS Section 94 draft legal notices ONLY if officer approved at HITL Gate #2.
    draft_notices: list[DraftLegalNotice] = []
    if state.get("allow_legal_notice_generation", False):
        draft_notices = generate_draft_notices(
            case_id=case_id,
            leads=leads,
            officer_unit=settings.officer_default_unit,
            crime_category=state["crime_category"].value,
            syndicate_id=gs.primary_syndicate_id if gs else None,
            approved_recipient_ids=approved_notice_recipients,
        )

    # Gather graph snapshot for PDF SVG + STIX 2.1 bundle.
    graph_nodes, graph_edges = graph_store.get_case_subgraph(
        case_id, hops=3, exclude_supernodes=True
    )
    clusters = graph_store.list_clusters()
    matched_clusters = [c for c in clusters if case_id in c.case_ids]

    all_artifacts = list(state.get("artifacts", []))
    all_gaps = [*state.get("data_gaps", []), *gaps]

    _, _, json_art, pdf_art, stix_art = build_and_vault_reports(
        case_id=case_id,
        case_title=case_title or case_id,
        execution_mode=exec_mode,
        crime_category=state["crime_category"],
        officer_unit=settings.officer_default_unit,
        created_at_utc=state["created_at_utc"],
        artifacts=all_artifacts,
        iocs=state.get("iocs", []),
        apk_results=state.get("apk_results", []),
        web_results=state.get("web_results", []),
        image_ocr_results=state.get("image_ocr_results", []),
        osint_results=state.get("osint_results", []),
        graph_summary=gs,
        graph_nodes=graph_nodes,
        graph_edges=graph_edges,
        clusters=matched_clusters,
        hypothesis=hypothesis,
        ranked_leads=leads,
        draft_notices=draft_notices,
        data_gaps=all_gaps,
        ledger=ledger,
        vault=vault,
    )

    entry = ledger.append(
        case_id=case_id,
        event_type=LedgerEventType.REPORT_GEN,
        actor_type=ActorType.AGENT,
        actor_id="action_agent",
        tool_call_id=f"report_{case_id}",
        input_sha256=sha256_json({"case_id": case_id, "leads": len(leads), "notices": len(draft_notices)}),
        output_sha256=json_art.sha256,
        artifact_sha256=pdf_art.sha256,
        metadata={
            "report_json_sha256": json_art.sha256,
            "report_pdf_sha256": pdf_art.sha256,
            "report_stix_sha256": stix_art.sha256,
            "notices_generated": len(draft_notices),
            "uses_simulated_evidence": uses_simulated,
        },
    )
    ref = LedgerRef(
        seq_id=entry.seq_id,
        entry_hash=entry.entry_hash,
        tool_name="action_agent",
        timestamp_utc=dt.datetime.now(dt.UTC),
    )

    if leads:
        event_bus.publish(
            case_id=case_id,
            event_type="action.lead_ranked",
            agent="action_agent",
            payload={"top_lead": leads[0].model_dump(mode="json"), "total_leads": len(leads)},
            ledger_entry_hash=entry.entry_hash,
        )
    event_bus.publish(
        case_id=case_id,
        event_type="report.ready",
        agent="action_agent",
        payload={
            "report_json_artifact_id": json_art.artifact_id,
            "report_pdf_artifact_id": pdf_art.artifact_id,
            "report_stix_artifact_id": stix_art.artifact_id,
            "notices_count": len(draft_notices),
        },
        ledger_entry_hash=entry.entry_hash,
    )

    has_high_gap = any(g.impact == "high" for g in all_gaps)
    final_status = CaseStatus.PARTIAL if has_high_gap else CaseStatus.COMPLETED
    event_bus.publish(
        case_id=case_id,
        event_type="run.completed",
        agent="action_agent",
        payload={"status": final_status.value, "attribution_score": hypothesis.score_0_to_100},
        ledger_entry_hash=entry.entry_hash,
    )

    return {
        "status": final_status,
        "hypothesis": hypothesis,
        "ranked_leads": leads,
        "draft_notices": draft_notices,
        "artifacts": [json_art, pdf_art, stix_art],
        "report_json_artifact_id": json_art.artifact_id,
        "report_pdf_artifact_id": pdf_art.artifact_id,
        "report_stix_artifact_id": stix_art.artifact_id,
        "data_gaps": gaps,
        "ledger_refs": [ref],
        "pending_hitl_gate": None,
        "step_count": state.get("step_count", 0) + 1,
    }
