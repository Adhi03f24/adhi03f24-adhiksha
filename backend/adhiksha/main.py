"""FastAPI application factory wiring DB, Ledger, Vault, GraphStore, MCP client, and LangGraph Runner."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from adhiksha import __version__
from adhiksha.agents.mcp_client import MCPToolClient
from adhiksha.agents.runner import InvestigationRunner
from adhiksha.api import (
    routes_auth,
    routes_cases,
    routes_forensics,
    routes_graph,
    routes_health,
    routes_ledger,
    routes_reports,
    ws_stream,
)
from adhiksha.api.deps import APIError, AppContainer
from adhiksha.api.events import EventBus
from adhiksha.api.ws_fanout import build_event_fanout
from adhiksha.config import Settings, get_settings
from adhiksha.db.database import AppDatabase
from adhiksha.graph.factory import build_graph_store
from adhiksha.ledger.anchors import LedgerAnchorManager
from adhiksha.ledger.base import ForensicLedger
from adhiksha.ledger.postgres_ledger import PostgresForensicLedger
from adhiksha.ledger.sqlite_ledger import SQLiteForensicLedger
from adhiksha.ledger.vault import EvidenceVault
from adhiksha.logging_setup import configure_logging
from adhiksha.schemas.api import ErrorResponse
from adhiksha.security.auth import OfficerStore, TokenManager, WSTicketStore


def _build_container(settings: Settings) -> AppContainer:
    settings.ensure_storage_dirs()
    app_db = AppDatabase(settings.app_db_path)
    officer_store = OfficerStore(app_db)
    officer_store.ensure_bootstrap_admin(settings)
    token_manager = TokenManager(settings)
    ws_ticket_store = WSTicketStore(
        ttl_seconds=settings.ws_ticket_ttl_seconds,
        app_db=app_db,
        redis_url=settings.redis_url if settings.ws_fanout_backend == "redis" else "",
    )

    ledger: ForensicLedger
    if settings.ledger_backend == "postgres":
        ledger = PostgresForensicLedger(settings.ledger_postgres_dsn.get_secret_value())
    else:
        ledger = SQLiteForensicLedger(settings.ledger_db_path)
    anchor_manager = LedgerAnchorManager(settings, app_db, ledger)
    vault = EvidenceVault(settings.vault_dir)
    graph_store = build_graph_store(settings, app_db)
    fanout = build_event_fanout(settings.ws_fanout_backend, settings.redis_url)
    event_bus = EventBus(app_db, fanout=fanout)
    mcp_client = MCPToolClient(settings=settings, ledger=ledger, event_bus=event_bus)
    runner = InvestigationRunner(
        settings=settings,
        app_db=app_db,
        graph_store=graph_store,
        mcp_client=mcp_client,
        vault=vault,
        ledger=ledger,
        event_bus=event_bus,
    )
    return AppContainer(
        settings=settings,
        app_db=app_db,
        ledger=ledger,
        anchor_manager=anchor_manager,
        vault=vault,
        graph_store=graph_store,
        event_bus=event_bus,
        mcp_client=mcp_client,
        runner=runner,
        officer_store=officer_store,
        token_manager=token_manager,
        ws_ticket_store=ws_ticket_store,
    )


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or get_settings()
    configure_logging()
    container = _build_container(cfg)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.container = container
        container.runner.recover_orphaned_cases()
        try:
            yield
        finally:
            close_fn = getattr(container.event_bus._fanout, "close", None)
            if callable(close_fn):
                await close_fn()
            container.graph_store.close()

    app = FastAPI(
        title="PROJECT ADHIKSHA API",
        version=__version__,
        lifespan=lifespan,
    )
    app.state.container = container

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-Request-ID", "Accept"],
    )

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next: object) -> object:
        response = await call_next(request)  # type: ignore[operator]
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.exception_handler(APIError)
    async def api_error_handler(request: Request, exc: APIError) -> JSONResponse:
        del request
        body = ErrorResponse(
            error_code=exc.error_code,
            message=exc.message,
            case_id=exc.case_id,
            details=exc.details,
            trace_id=f"tr_{uuid.uuid4().hex[:12]}",
        )
        return JSONResponse(status_code=exc.status_code, content=body.model_dump(mode="json"))

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        del request, exc
        body = ErrorResponse(
            error_code="INTERNAL_SERVER_ERROR",
            message="An internal server error occurred.",
            trace_id=f"tr_{uuid.uuid4().hex[:12]}",
        )
        return JSONResponse(status_code=500, content=body.model_dump(mode="json"))

    app.include_router(routes_health.router)
    app.include_router(routes_auth.router)
    app.include_router(routes_cases.router)
    app.include_router(routes_forensics.router)
    app.include_router(routes_graph.router)
    app.include_router(routes_reports.router)
    app.include_router(routes_ledger.router)
    app.include_router(ws_stream.router)
    return app


app = create_app()
