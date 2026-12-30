"""Abstract PDFRenderer interface."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class PDFRenderer(ABC):
    """Renders a canonical CaseReport dictionary into court-ready PDF bytes."""

    renderer_name: str

    @abstractmethod
    def render(self, report_data: dict[str, Any], graph_svg: str = "") -> bytes:
        """Return valid PDF bytes."""
