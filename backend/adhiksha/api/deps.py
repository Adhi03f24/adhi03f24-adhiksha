"""FastAPI dependency container, optional API-key auth guard, and typed API errors."""

from __future__ import annotations

import secrets
from collections.abc import Callable
from dataclasses import dataclass

import jwt
from fastapi import Depends, Header, HTTPException, Query, Request

from adhiksha.agents.mcp_client import MCPToolClient
from adhiksha.agents.runner import InvestigationRunner
from adhiksha.api.events import EventBus
from adhiksha.config import Settings
from adhiksha.db.database import AppDatabase
from adhiksha.graph.base import GraphStore
from adhiksha.ledger.anchors import LedgerAnchorManager
from adhiksha.ledger.base import ForensicLedger
from adhiksha.ledger.vault import EvidenceVault
from adhiksha.security.auth import (
    AuthenticatedOfficer,
    OfficerStore,
    Role,
    TokenManager,
    WSTicketStore,
)


class APIError(Exception):
    """Structured exception serialized into plan.md ErrorResponse envelope."""

    def __init__(
        self,
        *,
        status_code: int,
        error_code: str,
        message: str,
        case_id: str | None = None,
        details: dict[str, object] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code
        self.message = message
        self.case_id = case_id
        self.details = details or {}


@dataclass
class AppContainer:
    settings: Settings
    app_db: AppDatabase
    ledger: ForensicLedger
    anchor_manager: LedgerAnchorManager
    vault: EvidenceVault
    graph_store: GraphStore
    event_bus: EventBus
    mcp_client: MCPToolClient
    runner: InvestigationRunner
    officer_store: OfficerStore
    token_manager: TokenManager
    ws_ticket_store: WSTicketStore


def get_container(request: Request) -> AppContainer:
    container: AppContainer = request.app.state.container
    return container


def _extract_bearer(authorization: str | None) -> str | None:
    if not authorization:
        return None
    parts = authorization.strip().split(" ", 1)
    if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip():
        return parts[1].strip()
    return None


def get_current_officer(
    request: Request,
    authorization: str | None = Header(default=None, alias="Authorization"),
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
) -> AuthenticatedOfficer:
    """Resolve authenticated officer from Bearer JWT/OIDC, service X-API-Key, or demo fallback."""
    container = get_container(request)
    bearer = _extract_bearer(authorization)
    if bearer:
        try:
            officer = container.token_manager.verify_access_token(bearer)
        except (jwt.PyJWTError, ValueError, KeyError) as exc:
            raise APIError(
                status_code=401,
                error_code="INVALID_TOKEN",
                message=f"Invalid or expired bearer token: {exc}",
            ) from exc
        if officer.auth_method == "local_jwt":
            auth_state = container.officer_store.get_auth_state(officer.officer_id)
            if auth_state is not None:
                is_active, db_token_version = auth_state
                if not is_active:
                    raise APIError(
                        status_code=403,
                        error_code="ACCOUNT_DISABLED",
                        message="Officer account is disabled.",
                    )
                if officer.token_version != db_token_version:
                    raise APIError(
                        status_code=401,
                        error_code="SESSION_REVOKED",
                        message="Session has been revoked. Please sign in again.",
                    )
        return officer

    expected_key = container.settings.adhiksha_api_key.get_secret_value().strip()
    if x_api_key and expected_key and secrets.compare_digest(x_api_key, expected_key):
        return AuthenticatedOfficer(
            officer_id="service_api_key",
            username="service_api_key",
            full_name="Service API Key Principal",
            badge_id="SVC-KEY",
            unit_name=container.settings.officer_default_unit,
            role="admin",
            auth_method="service_api_key",
        )

    if x_api_key and expected_key:
        raise APIError(
            status_code=401,
            error_code="UNAUTHORIZED",
            message="Invalid X-API-Key header.",
        )

    # In required mode (or when legacy ADHIKSHA_API_KEY is configured), reject unauthenticated callers.
    if container.settings.effective_auth_mode == "required" or expected_key:
        raise APIError(
            status_code=401,
            error_code="UNAUTHORIZED",
            message="Authentication required. Provide a valid Bearer JWT or sign in via /api/v1/auth/login.",
        )

    return AuthenticatedOfficer(
        officer_id="operator_local",
        username="demo_operator",
        full_name="Demo Local Operator",
        badge_id="DEMO-LOCAL",
        unit_name=container.settings.officer_default_unit,
        role="admin",
        auth_method="unauthenticated_demo",
    )


def require_roles(*allowed_roles: Role) -> Callable[..., AuthenticatedOfficer]:
    """FastAPI dependency enforcing minimum RBAC role on protected endpoints."""

    def _dependency(
        officer: AuthenticatedOfficer = Depends(get_current_officer),
    ) -> AuthenticatedOfficer:
        if not officer.has_role(allowed_roles):
            raise APIError(
                status_code=403,
                error_code="FORBIDDEN",
                message=f"Role '{officer.role}' is not authorized for this action (requires one of: {', '.join(allowed_roles)}).",
            )
        return officer

    return _dependency


def require_api_key(
    officer: AuthenticatedOfficer = Depends(get_current_officer),
) -> AuthenticatedOfficer:
    """Backward-compatible auth guard enforcing viewer+ access (JWT, API key, or demo mode)."""
    return officer


def verify_ws_token(expected: str, token: str | None) -> bool:
    if not expected:
        return True
    if not token:
        return False
    return secrets.compare_digest(token, expected)


__all__ = [
    "APIError",
    "AppContainer",
    "AuthenticatedOfficer",
    "HTTPException",
    "Query",
    "get_container",
    "get_current_officer",
    "require_api_key",
    "require_roles",
    "verify_ws_token",
]
