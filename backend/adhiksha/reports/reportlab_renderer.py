"""Pure-Python ReportLab 9-section court-ready PDF fallback renderer."""

from __future__ import annotations

import html
import io
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from adhiksha.reports.base import PDFRenderer
from adhiksha.schemas.action import DRAFT_NOTICE_WATERMARK


def _safe(value: Any, max_len: int = 240) -> str:
    text = str(value if value is not None else "")
    return html.escape(text[:max_len])


class ReportLabRenderer(PDFRenderer):
    """Zero-system-dependency PDF renderer guaranteeing court packets on any host."""

    renderer_name = "reportlab"

    def render(self, report_data: dict[str, Any], graph_svg: str = "") -> bytes:
        del graph_svg  # SVG snapshot is preserved in canonical JSON & HTML template.
        buf = io.BytesIO()
        doc = SimpleDocTemplate(
            buf,
            pagesize=A4,
            leftMargin=14 * mm,
            rightMargin=14 * mm,
            topMargin=16 * mm,
            bottomMargin=16 * mm,
            title=f"ADHIKSHA Forensic Report - {report_data.get('case_id', '')}",
        )
        styles = getSampleStyleSheet()
        h1 = ParagraphStyle("H1", parent=styles["Heading1"], fontSize=16, textColor=colors.HexColor("#090D16"))
        h2 = ParagraphStyle("H2", parent=styles["Heading2"], fontSize=11, spaceBefore=10, textColor=colors.HexColor("#0F172A"))
        body = ParagraphStyle("Body", parent=styles["Normal"], fontSize=8.3, leading=11)
        warn_style = ParagraphStyle(
            "Warn",
            parent=styles["Normal"],
            fontSize=8,
            textColor=colors.HexColor("#92400E"),
            backColor=colors.HexColor("#FEF3C7"),
            borderPadding=4,
        )
        draft_style = ParagraphStyle(
            "Draft",
            parent=styles["Normal"],
            fontSize=7.8,
            textColor=colors.HexColor("#991B1B"),
            backColor=colors.HexColor("#FEE2E2"),
            borderPadding=3,
        )

        story: list[Any] = []
        case_id = _safe(report_data.get("case_id"))
        mode = _safe(str(report_data.get("execution_mode", "demo")).upper())

        # 1. Cover Sheet & Classification
        story.append(Paragraph("PROJECT ADHIKSHA — Forensic Evidence Packet", h1))
        story.append(
            Paragraph(
                f"<b>Case ID:</b> {case_id} | <b>Mode:</b> {mode} | "
                f"<b>Category:</b> {_safe(report_data.get('crime_category'))}",
                body,
            )
        )
        story.append(
            Paragraph(
                f"<b>Unit:</b> {_safe(report_data.get('officer_unit'))} | "
                f"<b>Generated (UTC):</b> {_safe(report_data.get('generated_at_utc'))}",
                body,
            )
        )
        if report_data.get("execution_mode") == "demo" or report_data.get("uses_simulated_evidence"):
            story.append(Spacer(1, 4))
            story.append(
                Paragraph(
                    "SIMULATED / DEMO EVIDENCE PRESENT (simulated-demo) — NOT FOR LIVE PROSECUTION OR BLOCKLISTING",
                    warn_style,
                )
            )
        story.append(Spacer(1, 6))

        # 2. Executive Attribution Summary
        story.append(Paragraph("2. Executive Attribution Summary", h2))
        hyp = report_data.get("hypothesis") or {}
        gs = report_data.get("graph_summary") or {}
        story.append(
            Paragraph(
                f"<b>Score:</b> {_safe(hyp.get('score_0_to_100', 0))}/100 "
                f"({_safe(hyp.get('confidence_level', 'unverified'))}) | "
                f"<b>Syndicate:</b> {_safe(gs.get('primary_syndicate_id') or 'None')}<br/>"
                f"{_safe(hyp.get('statement', 'Pending synthesis'), 500)}<br/>"
                f"<b>OPSEC Mistake:</b> {_safe(hyp.get('opsec_mistake_summary', 'N/A'), 400)}",
                body,
            )
        )

        # 3. BSA Section 63(4)(c) Digital-Evidence Hash Certificate Template
        bsa = report_data.get("bsa_section_63") or {}
        story.append(Paragraph("3. BSA Section 63(4)(c) Digital-Evidence Hash Certificate Template", h2))
        story.append(
            Paragraph(
                f"<b>Ledger Seq Range:</b> 1 .. {_safe(bsa.get('ledger_head_seq', 0))} | "
                f"<b>Head Hash:</b> {_safe(bsa.get('ledger_head_hash', ''))}<br/>"
                "<b>Certification:</b> [INVESTIGATING OFFICER TO FILL DEVICE SERIAL, CERTIFY &amp; SIGN]",
                body,
            )
        )
        art_rows = [["Filename", "Type", "SHA-256 (prefix)", "MD5"]]
        for art in (bsa.get("artifact_hashes") or [])[:20]:
            art_rows.append(
                [
                    _safe(art.get("filename"), 32),
                    _safe(art.get("artifact_type"), 18),
                    _safe(str(art.get("sha256", ""))[:28], 32),
                    _safe(art.get("md5"), 36),
                ]
            )
        story.append(_make_table(art_rows, [45 * mm, 28 * mm, 55 * mm, 52 * mm]))

        # 4. Timeline
        story.append(Paragraph("4. Chronological Chain-of-Custody Timeline", h2))
        tl_rows = [["Seq", "Event", "Actor", "Tool Call ID", "Hash (14)"]]
        for ev in (report_data.get("timeline") or [])[:25]:
            tl_rows.append(
                [
                    _safe(ev.get("seq_id")),
                    _safe(ev.get("event_type"), 18),
                    _safe(ev.get("actor_id"), 22),
                    _safe(ev.get("tool_call_id"), 24),
                    _safe(str(ev.get("entry_hash", ""))[:14]),
                ]
            )
        story.append(_make_table(tl_rows, [14 * mm, 32 * mm, 42 * mm, 54 * mm, 38 * mm]))

        # 5. RE & OCR Findings / IOCs
        story.append(Paragraph("5. Reverse-Engineering, OCR &amp; Validated IOCs", h2))
        ioc_rows = [["Type", "Value (Redacted/Safe)", "Conf", "Provider"]]
        for ioc in (report_data.get("iocs") or [])[:30]:
            ioc_rows.append(
                [
                    _safe(ioc.get("ioc_type"), 20),
                    _safe(ioc.get("display_value"), 64),
                    _safe(ioc.get("confidence"), 12),
                    _safe(ioc.get("provider_mode"), 14),
                ]
            )
        story.append(_make_table(ioc_rows, [32 * mm, 96 * mm, 24 * mm, 28 * mm]))

        # 6. OSINT Pivots & Data Gaps
        story.append(Paragraph("6. OSINT Pivots &amp; Data Gaps", h2))
        piv_rows = [["D", "Adapter", "Query", "Mode", "Summary"]]
        for p in (report_data.get("osint_results") or [])[:20]:
            piv_rows.append(
                [
                    _safe(p.get("pivot_depth")),
                    _safe(p.get("adapter_name"), 22),
                    _safe(p.get("query_ioc_value"), 32),
                    _safe(p.get("provider_mode"), 14),
                    _safe(p.get("summary"), 60),
                ]
            )
        story.append(_make_table(piv_rows, [10 * mm, 34 * mm, 46 * mm, 24 * mm, 66 * mm]))

        # 7. Weakest OPSEC Links
        story.append(Paragraph("7. Syndicate Graph &amp; Weakest OPSEC Links", h2))
        op_rows = [["#", "Node", "Type", "Score", "Tier", "Cases"]]
        for idx, link in enumerate((report_data.get("weakest_opsec_links") or [])[:10], 1):
            op_rows.append(
                [
                    str(idx),
                    _safe(link.get("display_label"), 38),
                    _safe(link.get("node_type"), 18),
                    _safe(link.get("opsec_score")),
                    _safe(link.get("jurisdiction_tier"), 22),
                    _safe(link.get("linked_case_count")),
                ]
            )
        story.append(_make_table(op_rows, [8 * mm, 62 * mm, 28 * mm, 16 * mm, 46 * mm, 20 * mm]))

        # 8. Ranked Next-Best-Lead Action Plan
        story.append(Paragraph("8. Ranked Next-Best-Lead Unmasking Action Plan", h2))
        lead_rows = [["#", "Target", "Recipient", "Legal Basis", "Effort"]]
        for lead in (report_data.get("ranked_leads") or [])[:10]:
            lead_rows.append(
                [
                    _safe(lead.get("rank")),
                    _safe(lead.get("target_value"), 38),
                    _safe(lead.get("legal_recipient"), 34),
                    _safe(lead.get("legal_basis"), 28),
                    _safe(lead.get("effort_tier"), 16),
                ]
            )
        story.append(_make_table(lead_rows, [8 * mm, 58 * mm, 52 * mm, 40 * mm, 22 * mm]))

        # 9. Draft Legal Notices Annex
        story.append(PageBreak())
        story.append(Paragraph("9. Annex — Draft Legal Data-Request Notices", h2))
        notices = report_data.get("draft_notices") or []
        if not notices:
            story.append(Paragraph("No draft notices generated (skipped at HITL gate or no eligible leads).", body))
        for ntc in notices:
            story.append(Paragraph(_safe(ntc.get("watermark", DRAFT_NOTICE_WATERMARK)), draft_style))
            story.append(
                Paragraph(
                    f"<b>{_safe(ntc.get('subject'))}</b> ({_safe(ntc.get('authority_type'))})<br/>"
                    f"{_safe(ntc.get('body_markdown'), 900).replace(chr(10), '<br/>')}",
                    body,
                )
            )
            story.append(Spacer(1, 8))

        def _decorate(canvas: Any, doc_obj: Any) -> None:
            canvas.saveState()
            canvas.setFont("Helvetica", 7)
            canvas.setFillColor(colors.HexColor("#B45309"))
            canvas.drawString(14 * mm, 8 * mm, DRAFT_NOTICE_WATERMARK)
            canvas.setFillColor(colors.HexColor("#475569"))
            canvas.drawRightString(A4[0] - 14 * mm, 8 * mm, f"Page {doc_obj.page}")
            canvas.restoreState()

        doc.build(story, onFirstPage=_decorate, onLaterPages=_decorate)
        return buf.getvalue()


def _make_table(rows: list[list[str]], col_widths: list[float]) -> Table:
    tbl = Table(rows, colWidths=col_widths, repeatRows=1)
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                ("FONTSIZE", (0, 0), (-1, -1), 6.8),
                ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ("LEFTPADDING", (0, 0), (-1, -1), 3),
                ("RIGHTPADDING", (0, 0), (-1, -1), 3),
                ("TOPPADDING", (0, 0), (-1, -1), 2.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2.5),
            ]
        )
    )
    return tbl
