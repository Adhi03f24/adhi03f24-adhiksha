"""SSRF-enforcing, JSONL-logging HTTP/CONNECT egress proxy."""

from __future__ import annotations

from typing import Any

__all__ = ["create_proxy_server", "evaluate_target"]


def __getattr__(name: str) -> Any:
    if name in __all__:
        from sandboxes.egress_proxy import proxy

        return getattr(proxy, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
