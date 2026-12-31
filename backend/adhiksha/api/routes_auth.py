"""Authentication, officer provisioning (admin), and single-use WebSocket ticket routes."""

from __future__ import annotations

import sqlite3
import threading
import time
from typing import Any

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field

from adhiksha.api.deps import (
    APIError,
    AppContainer,
    AuthenticatedOfficer,
    get_container,
    get_current_officer,
    require_roles,
)
from adhiksha.security.auth import AccountDisabledError, Role

router = APIRouter(prefix="/api/v1", tags=["auth"])

_LOGIN_WINDOW_S = 60.0
_LOGIN_MAX_FAILURES = 10
_login_failures: dict[str, list[float]] = {}
_login_lock = threading.Lock()


def _check_login_rate_limit(bucket: str) -> None:
    now = time.monotonic()
    with _login_lock:
        recent = [t for t in _login_failures.get(bucket, []) if now - t < _LOGIN_WINDOW_S]
        if recent:
            _login_failures[bucket] = recent
        else:
            _login_failures.pop(bucket, None)
        if len(recent) >= _LOGIN_MAX_FAILURES:
            raise APIError(
                status_code=429,
                error_code="RATE_LIMITED",
                message="Too many failed login attempts. Please retry shortly.",
            )


def _record_login_failure(bucket: str) -> None:
    now = time.monotonic()
    with _login_lock:
        recent = [t for t in _login_failures.get(bucket, []) if now - t < _LOGIN_WINDOW_S]
        recent.append(now)
        _login_failures[bucket] = recent


def _clear_login_failures(bucket: str) -> None:
    with _login_lock:
        _login_failures.pop(bucket, None)


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=120)
    password: str = Field(min_length=1, max_length=256)


class CreateOfficerRequest(BaseModel):
    username: str = Field(min_length=3, max_length=80)
    password: str = Field(min_length=8, max_length=256)
    full_name: str = Field(min_length=1, max_length=160)
    badge_id: str = Field(min_length=1, max_length=80)
    unit_name: str = Field(default="Cyber Crime Police Station", max_length=200)
    role: Role = "investigator"


class UpdateOfficerRequest(BaseModel):
    is_active: bool | None = None
    password: str | None = Field(default=None, min_length=8, max_length=256)


class WSTicketRequest(BaseModel):
    case_id: str = Field(min_length=1, max_length=120)


@router.post("/auth/login")
def login_officer(
    body: LoginRequest,
    request: Request,
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    client_ip = request.client.host if request.client else "unknown"
    bucket = f"{client_ip}:{body.username.strip().lower()}"
    _check_login_rate_limit(bucket)
    try:
        officer = container.officer_store.authenticate(body.username, body.password)
    except AccountDisabledError as exc:
        _clear_login_failures(bucket)
        raise APIError(
            status_code=403,
            error_code="ACCOUNT_DISABLED",
            message="Officer account is disabled.",
        ) from exc
    if officer is None:
        _record_login_failure(bucket)
        raise APIError(
            status_code=401,
            error_code="INVALID_CREDENTIALS",
            message="Invalid username or password.",
        )
    _clear_login_failures(bucket)
    token, expires_in = container.token_manager.issue_access_token(officer)
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": expires_in,
        "officer": officer.to_public_dict(),
    }


@router.get("/auth/me")
def get_me(
    officer: AuthenticatedOfficer = Depends(get_current_officer),
) -> dict[str, Any]:
    return {"officer": officer.to_public_dict()}


@router.get("/auth/officers")
def list_officers(
    container: AppContainer = Depends(get_container),
    _admin: AuthenticatedOfficer = Depends(require_roles("admin")),
) -> dict[str, Any]:
    return {"items": container.officer_store.list_officers()}


@router.post("/auth/officers", status_code=201)
def create_officer(
    body: CreateOfficerRequest,
    container: AppContainer = Depends(get_container),
    _admin: AuthenticatedOfficer = Depends(require_roles("admin")),
) -> dict[str, Any]:
    try:
        created = container.officer_store.create_officer(
            username=body.username,
            password=body.password,
            full_name=body.full_name,
            badge_id=body.badge_id,
            unit_name=body.unit_name,
            role=body.role,
        )
    except sqlite3.IntegrityError as exc:
        raise APIError(
            status_code=409,
            error_code="OFFICER_EXISTS",
            message=f"Username '{body.username}' already exists.",
        ) from exc
    except ValueError as exc:
        raise APIError(
            status_code=400,
            error_code="INVALID_OFFICER",
            message=str(exc),
        ) from exc
    return {"officer": created}


@router.patch("/auth/officers/{username}")
def update_officer(
    username: str,
    body: UpdateOfficerRequest,
    container: AppContainer = Depends(get_container),
    admin: AuthenticatedOfficer = Depends(require_roles("admin")),
) -> dict[str, Any]:
    target_username = username.strip().lower()
    if body.is_active is False and target_username == admin.username.strip().lower():
        raise APIError(
            status_code=400,
            error_code="CANNOT_DISABLE_SELF",
            message="Administrators cannot disable their own account.",
        )
    if body.is_active is None and body.password is None:
        raise APIError(
            status_code=400,
            error_code="INVALID_OFFICER",
            message="Provide is_active and/or password to update.",
        )
    try:
        updated = container.officer_store.update_officer(
            username=target_username,
            is_active=body.is_active,
            password=body.password,
        )
    except ValueError as exc:
        raise APIError(
            status_code=400,
            error_code="INVALID_OFFICER",
            message=str(exc),
        ) from exc
    if updated is None:
        raise APIError(
            status_code=404,
            error_code="OFFICER_NOT_FOUND",
            message=f"Officer '{target_username}' not found.",
        )
    if body.is_active is False or body.password is not None:
        container.ws_ticket_store.revoke_officer(str(updated["officer_id"]))
    return {"officer": updated}


@router.post("/ws-ticket")
def issue_ws_ticket(
    body: WSTicketRequest,
    container: AppContainer = Depends(get_container),
    officer: AuthenticatedOfficer = Depends(get_current_officer),
) -> dict[str, Any]:
    ticket, expires_in = container.ws_ticket_store.issue(officer, body.case_id)
    return {
        "ticket": ticket,
        "case_id": body.case_id,
        "expires_in": expires_in,
    }
