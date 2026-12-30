"""Health, MCP adapter capability, and non-secret runtime configuration endpoints."""

from __future__ import annotations

import shutil
from typing import Any

from fastapi import APIRouter, Depends

from adhiksha import __version__
from adhiksha.api.deps import AppContainer, get_container, require_api_key
from adhiksha.reports.builder import get_active_pdf_renderer_name

router = APIRouter(prefix="/api/v1", tags=["system"])


@router.get("/health")
def health(container: AppContainer = Depends(get_container)) -> dict[str, Any]:
    verification = container.ledger.verify_integrity()
    anchor_valid, anchor_reason, _ = container.anchor_manager.verify_latest_anchor()
    is_ok = verification.valid and (anchor_valid is not False)
    return {
        "status": "ok" if is_ok else "degraded",
        "version": __version__,
        "execution_mode": container.settings.execution_mode,
        "llm_provider": container.settings.llm_provider,
        "graph_backend": container.graph_store.backend_name,
        "ledger_valid": verification.valid,
        "ledger_checked_entries": verification.checked_entries,
        "ledger_anchor_valid": anchor_valid,
        "ledger_anchor_reason": anchor_reason,
        "pdf_renderer_active": get_active_pdf_renderer_name(),
        "ws_fanout_backend": container.event_bus.fanout_backend,
        "mcp_transport": container.settings.mcp_transport,
        "mcp_circuit_states": container.mcp_client.circuit_states(),
        "sandbox_docker_available": shutil.which("docker") is not None,
    }


@router.get("/adapters", dependencies=[Depends(require_api_key)])
async def list_adapters(container: AppContainer = Depends(get_container)) -> dict[str, Any]:
    return {"adapters": await container.mcp_client.list_capabilities_async()}


@router.get("/config/runtime", dependencies=[Depends(require_api_key)])
def runtime_config(container: AppContainer = Depends(get_container)) -> dict[str, Any]:
    return container.settings.public_runtime_summary()
