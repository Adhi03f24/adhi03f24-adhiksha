"""mcp_apk_re — Static Android APK reverse-engineering FastMCP server."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from mcp_servers.mcp_apk_re.server import create_mcp_server, mcp

__all__ = ["create_mcp_server", "mcp"]


def __getattr__(name: str) -> Any:
    if name in {"create_mcp_server", "mcp"}:
        from mcp_servers.mcp_apk_re import server

        return getattr(server, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
