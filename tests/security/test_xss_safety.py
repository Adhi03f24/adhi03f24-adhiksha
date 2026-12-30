"""Security tests verifying XSS escaping across API error envelopes, SVG graph snapshots, and Jinja2 PDF templates."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
from jinja2 import Environment, FileSystemLoader, select_autoescape

from adhiksha.config import Settings
from adhiksha.main import create_app
from adhiksha.reports.graph_svg import render_graph_svg
from adhiksha.schemas.enums import NodeLabel
from adhiksha.schemas.graph import GraphNode


def test_svg_and_pdf_template_escape_adversarial_xss_payloads() -> None:
    payload_str = "<script>alert('xss')</script><img src=x onerror=alert(1)>"
    svg = render_graph_svg(
        [GraphNode(node_id="url:xss", label=NodeLabel.URL, display_label=payload_str)],
        [],
    )
    assert "<script>" not in svg
    assert "<img " not in svg
    assert "&lt;script&gt;" in svg

    tpl_dir = Path(__file__).resolve().parents[2] / "backend" / "adhiksha" / "reports" / "templates"
    env = Environment(
        loader=FileSystemLoader(str(tpl_dir)),
        autoescape=select_autoescape(["html", "j2"]),
    )
    rendered = env.get_template("forensic_report.html.j2").render(
        report={
            "case_id": "CASE-XSS-TEST",
            "case_title": payload_str,
            "execution_mode": "demo",
            "crime_category": "phishing_portal",
            "officer_unit": payload_str,
            "created_at_utc": "2026-12-29T00:00:00Z",
            "generated_at_utc": "2026-12-29T00:00:00Z",
            "labels": ["simulated-demo"],
            "hypothesis": {
                "statement": payload_str,
                "score_0_to_100": 50,
                "confidence_level": "medium",
                "opsec_mistake_summary": payload_str,
                "uses_simulated_evidence": True,
            },
            "bsa_section_63": {
                "statute": "Bharatiya Sakshya Adhiniyam, 2023 — Section 63(4)(c)",
                "ledger_head_hash": "0" * 64,
                "ledger_checked_entries": 1,
                "artifacts": [],
            },
            "artifacts": [],
            "iocs": [],
            "apk_results": [],
            "web_results": [],
            "image_ocr_results": [],
            "osint_results": [],
            "ranked_leads": [],
            "draft_notices": [],
            "data_gaps": [],
            "timeline": [],
        },
        css_text="",
        graph_svg=svg,
    )
    assert "<script>alert('xss')</script>" not in rendered
    assert "<img src=x onerror=alert(1)>" not in rendered
    assert "&lt;script&gt;" in rendered


def test_api_artifact_download_sets_nosniff_and_csp(tmp_path: Path) -> None:
    cfg = Settings(
        _env_file=None,  # type: ignore[call-arg]
        execution_mode="demo",
        storage_root=tmp_path / "storage",
    )
    app = create_app(cfg)
    with TestClient(app) as client:
        case_id = client.post("/api/v1/cases/demo/DEMO-2026-003?auto_run=false").json()["case_id"]
        arts = client.get(f"/api/v1/cases/{case_id}").json()["artifacts"]
        assert len(arts) == 1
        dl = client.get(f"/api/v1/cases/{case_id}/artifacts/{arts[0]['artifact_id']}/download")
        assert dl.status_code == 200
        assert dl.headers.get("x-content-type-options") == "nosniff"
        assert "default-src 'none'" in (dl.headers.get("content-security-policy") or "")
