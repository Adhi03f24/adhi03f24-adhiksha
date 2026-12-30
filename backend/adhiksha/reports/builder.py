"""Assembles canonical forensic JSON (BSA Sec 63), PDF (WeasyPrint -> ReportLab fallback), and STIX 2.1 exports."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import Any, Literal

from adhiksha import __version__
from adhiksha.ledger.base import ForensicLedger
from adhiksha.ledger.vault import EvidenceVault
from adhiksha.reports.base import PDFRenderer
from adhiksha.reports.graph_svg import render_graph_svg
from adhiksha.reports.reportlab_renderer import ReportLabRenderer
from adhiksha.reports.stix_exporter import export_stix_bundle
from adhiksha.reports.weasyprint_renderer import WeasyPrintRenderer
from adhiksha.schemas.action import (
    AttributionHypothesis,
    DataGapItem,
    DraftLegalNotice,
    RankedLead,
)
from adhiksha.schemas.analysis import APKAnalysisResult, OSINTPivotResult, WebAnalysisResult
from adhiksha.schemas.artifacts import EvidenceArtifact, IOCRecord
from adhiksha.schemas.enums import CrimeCategory, ExecutionMode, IOCType
from adhiksha.schemas.graph import GraphEdge, GraphNode, GraphResolutionSummary, SyndicateCluster
from adhiksha.security.secret_redactor import redact_dict

logger = logging.getLogger(__name__)
_last_fallback_logged = False


def select_pdf_renderer() -> PDFRenderer:
    """Prefer WeasyPrint when system Pango/Cairo libs exist; fall back cleanly to ReportLab."""
    global _last_fallback_logged
    try:
        return WeasyPrintRenderer()
    except Exception as exc:
        if not _last_fallback_logged:
            logger.warning(
                "WeasyPrint PDF renderer unavailable (%s); falling back to ReportLabRenderer.",
                exc,
            )
            _last_fallback_logged = True
        return ReportLabRenderer()


def get_active_pdf_renderer_name() -> Literal["weasyprint", "reportlab_fallback"]:
    """Report which PDF engine is currently active for /api/v1/health telemetry."""
    renderer = select_pdf_renderer()
    return "weasyprint" if isinstance(renderer, WeasyPrintRenderer) else "reportlab_fallback"


def build_and_vault_reports(
    *,
    case_id: str,
    case_title: str,
    execution_mode: ExecutionMode,
    crime_category: CrimeCategory,
    officer_unit: str,
    created_at_utc: str,
    artifacts: list[EvidenceArtifact],
    iocs: list[IOCRecord],
    apk_results: list[APKAnalysisResult],
    web_results: list[WebAnalysisResult],
    image_ocr_results: list[dict[str, Any]],
    osint_results: list[OSINTPivotResult],
    graph_summary: GraphResolutionSummary | None,
    graph_nodes: list[GraphNode],
    graph_edges: list[GraphEdge],
    clusters: list[SyndicateCluster],
    hypothesis: AttributionHypothesis | None,
    ranked_leads: list[RankedLead],
    draft_notices: list[DraftLegalNotice],
    data_gaps: list[DataGapItem],
    ledger: ForensicLedger,
    vault: EvidenceVault,
) -> tuple[dict[str, Any], dict[str, Any], EvidenceArtifact, EvidenceArtifact, EvidenceArtifact]:
    """Build JSON, PDF, and STIX 2.1 bundles, store all three in EvidenceVault, and return artifacts."""
    head_seq, head_hash = ledger.get_head()
    timeline = [e.model_dump(mode="json") for e in ledger.list_entries(case_id=case_id, limit=250)]
    now_utc = datetime.now(UTC).isoformat()

    uses_simulated = execution_mode == ExecutionMode.DEMO or any(
        ioc.provider_mode.value in {"mock", "demo_fixture"} for ioc in iocs
    ) or any(
        p.provider_mode.value in {"mock", "demo_fixture"} for p in osint_results
    )

    weakest_id = (
        graph_summary.weakest_opsec_links[0].node_id
        if graph_summary and graph_summary.weakest_opsec_links
        else None
    )
    svg_snapshot = render_graph_svg(graph_nodes, graph_edges, weakest_opsec_node_id=weakest_id)

    report_payload: dict[str, Any] = redact_dict(
        {
            "schema_version": "1.0",
            "tool_name": "PROJECT ADHIKSHA",
            "tool_version": __version__,
            "case_id": case_id,
            "case_title": case_title,
            "execution_mode": execution_mode.value,
            "uses_simulated_evidence": uses_simulated,
            "labels": ["simulated-demo"] if uses_simulated else ["live-investigation"],
            "crime_category": crime_category.value,
            "officer_unit": officer_unit,
            "generated_at_utc": now_utc,
            "bsa_section_63": {
                "statute": "Bharatiya Sakshya Adhiniyam, 2023 — Section 63(4)(c)",
                "ledger_head_seq": head_seq,
                "ledger_head_hash": head_hash,
                "officer_certification_status": "PENDING_OFFICER_FILL_AND_SIGNATURE",
                "artifact_hashes": [
                    {
                        "artifact_id": a.artifact_id,
                        "filename": a.filename,
                        "artifact_type": a.artifact_type,
                        "sha256": a.sha256,
                        "md5": a.md5,
                        "sha1": a.sha1,
                        "size_bytes": a.size_bytes,
                    }
                    for a in artifacts
                ],
            },
            "hypothesis": hypothesis.model_dump(mode="json") if hypothesis else None,
            "graph_summary": graph_summary.model_dump(mode="json") if graph_summary else None,
            "weakest_opsec_links": (
                [w.model_dump(mode="json") for w in graph_summary.weakest_opsec_links]
                if graph_summary
                else []
            ),
            "timeline": timeline,
            "iocs": [i.model_dump(mode="json") for i in iocs],
            "apk_results": [r.model_dump(mode="json") for r in apk_results],
            "web_results": [r.model_dump(mode="json") for r in web_results],
            "image_ocr_results": image_ocr_results,
            "osint_results": [p.model_dump(mode="json") for p in osint_results],
            "ranked_leads": [ld.model_dump(mode="json") for ld in ranked_leads],
            "draft_notices": [n.model_dump(mode="json") for n in draft_notices],
            "data_gaps": [g.model_dump(mode="json") for g in data_gaps],
        }
    )

    json_bytes = json.dumps(report_payload, indent=2, sort_keys=True, default=str).encode("utf-8")
    json_blob = vault.put_bytes(json_bytes)
    json_art = EvidenceArtifact(
        artifact_id=f"art_rpt_json_{case_id}",
        case_id=case_id,
        filename=f"{case_id}_forensic_report.json",
        artifact_type="report_json",
        mime_type="application/json",
        size_bytes=json_blob.size_bytes,
        sha256=json_blob.sha256,
        md5=json_blob.md5,
        sha1=json_blob.sha1,
        vault_relpath=json_blob.vault_relpath,
        intake_timestamp_utc=datetime.now(UTC),
        custody_ledger_seq=max(1, head_seq),
    )

    # PDF via WeasyPrint primary / ReportLab fallback.
    renderer = select_pdf_renderer()
    try:
        pdf_bytes = renderer.render(report_payload, graph_svg=svg_snapshot)
    except Exception:
        logger.warning("Primary PDF renderer failed; falling back to ReportLab.")
        pdf_bytes = ReportLabRenderer().render(report_payload, graph_svg=svg_snapshot)

    pdf_blob = vault.put_bytes(pdf_bytes)
    pdf_art = EvidenceArtifact(
        artifact_id=f"art_rpt_pdf_{case_id}",
        case_id=case_id,
        filename=f"{case_id}_forensic_report.pdf",
        artifact_type="report_pdf",
        mime_type="application/pdf",
        size_bytes=pdf_blob.size_bytes,
        sha256=pdf_blob.sha256,
        md5=pdf_blob.md5,
        sha1=pdf_blob.sha1,
        vault_relpath=pdf_blob.vault_relpath,
        intake_timestamp_utc=datetime.now(UTC),
        custody_ledger_seq=max(1, head_seq),
    )

    # STIX 2.1 Threat-Intel Bundle.
    utr_numbers = [i.normalized_value for i in iocs if i.ioc_type == IOCType.UTR_NUMBER]
    apk_hashes = [
        {"sha256": a.sha256, "md5": a.md5, "sha1": a.sha1}
        for a in artifacts
        if a.artifact_type == "apk"
    ]
    stix_bundle = export_stix_bundle(
        case_id=case_id,
        case_title=case_title,
        summary=hypothesis.statement if hypothesis else f"ADHIKSHA forensic bundle for {case_id}",
        execution_mode=execution_mode,
        created_at_utc=created_at_utc,
        officer_unit=officer_unit,
        nodes=graph_nodes,
        edges=graph_edges,
        clusters=clusters,
        utr_numbers=utr_numbers,
        apk_hashes=apk_hashes,
    )
    stix_bytes = json.dumps(stix_bundle, indent=2, sort_keys=True, default=str).encode("utf-8")
    stix_blob = vault.put_bytes(stix_bytes)
    stix_art = EvidenceArtifact(
        artifact_id=f"art_rpt_stix_{case_id}",
        case_id=case_id,
        filename=f"{case_id}.stix2.json",
        artifact_type="report_stix",
        mime_type="application/stix+json;version=2.1",
        size_bytes=stix_blob.size_bytes,
        sha256=stix_blob.sha256,
        md5=stix_blob.md5,
        sha1=stix_blob.sha1,
        vault_relpath=stix_blob.vault_relpath,
        intake_timestamp_utc=datetime.now(UTC),
        custody_ledger_seq=max(1, head_seq),
    )

    return report_payload, stix_bundle, json_art, pdf_art, stix_art
