"""Optional WeasyPrint HTML/CSS -> PDF renderer (primary in Docker when Pango/Cairo installed)."""

from __future__ import annotations

import importlib
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from adhiksha.reports.base import PDFRenderer

_TEMPLATES_DIR = Path(__file__).parent / "templates"


class WeasyPrintRenderer(PDFRenderer):
    """Renders 9-section HTML/CSS forensic packet via WeasyPrint if installed."""

    renderer_name = "weasyprint"

    def __init__(self) -> None:
        self._weasyprint = importlib.import_module("weasyprint")
        self._env = Environment(
            loader=FileSystemLoader(str(_TEMPLATES_DIR)),
            autoescape=select_autoescape(["html", "j2"]),
        )
        self._css_text = (_TEMPLATES_DIR / "report.css").read_text(encoding="utf-8")

    def render(self, report_data: dict[str, Any], graph_svg: str = "") -> bytes:
        template = self._env.get_template("forensic_report.html.j2")
        html_doc = template.render(
            report=report_data,
            css_text=self._css_text,
            graph_svg=graph_svg,
        )
        pdf_bytes: bytes = self._weasyprint.HTML(string=html_doc).write_pdf()
        return pdf_bytes
