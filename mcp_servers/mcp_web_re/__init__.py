"""ADHIKSHA isolated web reverse-engineering MCP server (mcp_web_re)."""

from __future__ import annotations

from typing import Any

__all__ = ["create_server", "mcp"]


def __getattr__(name: str) -> Any:
    if name in __all__:
        from mcp_servers.mcp_web_re import server

        return getattr(server, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
