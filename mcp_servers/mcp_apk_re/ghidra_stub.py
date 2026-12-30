"""Pluggable native binary analyzer protocol and Ghidra headless MCP stub adapter."""

from __future__ import annotations

import os
from typing import Any, Protocol
from urllib.parse import urlsplit


class NativeBinaryAnalyzer(Protocol):
    """Protocol implemented by native ELF decompiler integrations (e.g., Ghidra MCP)."""

    def analyze(
        self,
        binary_bytes: bytes,
        *,
        library_name: str,
        arch: str,
    ) -> dict[str, Any]:
        """Analyze a native binary buffer and return structured metadata."""
        ...


class GhidraDecompilerAdapter:
    """Stub adapter for a future headless Ghidra MCP server.

    Never fabricates decompiled code: always reports ``stub_unavailable`` until
    a live Ghidra MCP RPC client is wired in.
    """

    def __init__(self, mcp_url: str | None = None) -> None:
        raw_url = os.getenv("GHIDRA_MCP_URL", "") if mcp_url is None else mcp_url
        self.mcp_url = raw_url.strip()

    def analyze(
        self,
        binary_bytes: bytes,
        *,
        library_name: str,
        arch: str,
    ) -> dict[str, Any]:
        if not self.mcp_url:
            return {
                "ghidra_analysis": "stub_unavailable",
                "configured": False,
                "reason": "GHIDRA_MCP_URL is not configured",
                "library_name": library_name,
                "arch": arch,
                "size_bytes": len(binary_bytes),
                "decompiled_functions": [],
            }

        parsed = urlsplit(self.mcp_url)
        endpoint_host = parsed.hostname or "unknown"
        return {
            "ghidra_analysis": "stub_unavailable",
            "configured": True,
            "endpoint_host": endpoint_host,
            "reason": "Ghidra MCP RPC client is stubbed in Phase 2; live decompilation unavailable",
            "library_name": library_name,
            "arch": arch,
            "size_bytes": len(binary_bytes),
            "decompiled_functions": [],
        }
