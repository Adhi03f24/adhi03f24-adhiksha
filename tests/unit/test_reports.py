"""Unit tests for BSA Section 63 JSON/PDF reports, BNSS 94 draft notices, SVG snapshot, and HTML escaping."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from adhiksha.ledger.sqlite_ledger import SQLiteForensicLedger
from adhiksha.ledger.vault import EvidenceVault
from adhiksha.reports.builder import build_and_vault_reports
from adhiksha.reports.graph_svg import render_graph_svg
from adhiksha.reports.reportlab_renderer import ReportLabRenderer
from adhiksha.reports.templates.legal_notices import generate_draft_notices
from adhiksha.schemas.action import DRAFT_NOTICE_WATERMARK, AttributionHypothesis, RankedLead
from adhiksha.schemas.artifacts import EvidenceArtifact
from adhiksha.schemas.enums import (
    ConfidenceLevel,
    CrimeCategory,
    ExecutionMode,
    NodeLabel,
    ProviderMode,
)
from adhiksha.schemas.graph import GraphNode


def test_pdf_json_stix_and_notices_generation(
    temp_ledger: SQLiteForensicLedger,
    temp_vault: EvidenceVault,
) -> None:
    lead = RankedLead(
        rank=1,
        target_entity_type="BankAccount",
        target_value="DEMO0000101:ACCT_HASH_AGG_01",
        legal_recipient="Bank / PSP Nodal Officer",
        legal_basis="Section 94 BNSS, 2023",
        expected_unmasking_value="KYC, PAN, mobile",
        confidence=ConfidenceLevel.HIGH,
        effort_tier="low_24h",
        cited_tool_call_ids=["tc_001_bank"],
        rationale="Domestic aggregator account links cases.",
        provider_mode=ProviderMode.MOCK,
    )
    notices = generate_draft_notices(
        case_id="DEMO-2026-001",
        leads=[lead],
        officer_unit="Demo Cyberdome",
        crime_category="fake_govt_utility_apk",
        syndicate_id="SYNDICATE-DEMO-01",
    )
    assert len(notices) == 1
    assert notices[0].watermark == DRAFT_NOTICE_WATERMARK
    assert DRAFT_NOTICE_WATERMARK in notices[0].body_markdown
    assert "Section 94" in notices[0].body_markdown

    blob = temp_vault.put_bytes(b"DEMO_ARTIFACT")
    art = EvidenceArtifact(
        artifact_id="art_1",
        case_id="DEMO-2026-001",
        filename="kseb_bill_kyc_demo.apk",
        artifact_type="apk",
        mime_type="application/vnd.android.package-archive",
        size_bytes=blob.size_bytes,
        sha256=blob.sha256,
        md5=blob.md5,
        sha1=blob.sha1,
        vault_relpath=blob.vault_relpath,
        intake_timestamp_utc=datetime(2026, 12, 29, 0, 0, 0, tzinfo=UTC),
        custody_ledger_seq=1,
    )

    payload, stix, json_art, pdf_art, stix_art = build_and_vault_reports(
        case_id="DEMO-2026-001",
        case_title="<script>alert('xss')</script> Demo",
        execution_mode=ExecutionMode.DEMO,
        crime_category=CrimeCategory.FAKE_GOVT_UTILITY_APK,
        officer_unit="Demo Cyberdome",
        created_at_utc="2026-12-29T00:00:00Z",
        artifacts=[art],
        iocs=[],
        apk_results=[],
        web_results=[],
        image_ocr_results=[],
        osint_results=[],
        graph_summary=None,
        graph_nodes=[
            GraphNode(
                node_id="bank:DEMO0000101:ACCT_HASH_AGG_01",
                label=NodeLabel.BANK_ACCOUNT,
                display_label="DEMO0000101:ACCT_HASH_AGG_01",
                provider_mode=ProviderMode.MOCK,
            )
        ],
        graph_edges=[],
        clusters=[],
        hypothesis=AttributionHypothesis(
            statement="Synthetic test statement",
            score_0_to_100=96,
            confidence_level=ConfidenceLevel.HIGH,
            opsec_mistake_summary="Domestic bank account exposed.",
            supporting_tool_call_ids=["tc_001_bank"],
            uses_simulated_evidence=True,
        ),
        ranked_leads=[lead],
        draft_notices=notices,
        data_gaps=[],
        ledger=temp_ledger,
        vault=temp_vault,
    )

    assert payload["bsa_section_63"]["statute"].startswith("Bharatiya Sakshya Adhiniyam")
    assert "simulated-demo" in payload["labels"]
    assert stix["type"] == "bundle"
    assert json_art.artifact_type == "report_json"
    assert stix_art.mime_type == "application/stix+json;version=2.1"

    pdf_bytes = temp_vault.resolve_safe(pdf_art.vault_relpath).read_bytes()
    assert pdf_bytes.startswith(b"%PDF-1.")
    assert len(pdf_bytes) > 1500

    # Verify SVG and Jinja2 template escape untrusted HTML/JS safely.
    svg = render_graph_svg(
        [GraphNode(node_id="x", label=NodeLabel.URL, display_label="<script>alert(1)</script>")],
        [],
    )
    assert "<script>" not in svg
    assert "&lt;script&gt;" in svg

    tpl_dir = Path(__file__).resolve().parents[2] / "backend" / "adhiksha" / "reports" / "templates"
    env = Environment(loader=FileSystemLoader(str(tpl_dir)), autoescape=select_autoescape(["html", "j2"]))
    rendered = env.get_template("forensic_report.html.j2").render(
        report=payload,
        css_text="",
        graph_svg=svg,
    )
    assert "<script>alert('xss')</script>" not in rendered
    assert "&lt;script&gt;" in rendered

    # Explicit direct ReportLab fallback check.
    raw_pdf = ReportLabRenderer().render(payload)
    assert raw_pdf.startswith(b"%PDF-1.")
