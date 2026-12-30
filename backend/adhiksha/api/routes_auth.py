"""Authentication, officer provisioning (admin), and single-use WebSocket ticket routes."""

from __future__ import annotations

import sqlite3
from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from adhiksha.api.deps import (
    APIError,
    AppContainer,
    AuthenticatedOfficer,
    get_container,
    get_current_officer,
    require_roles,
)
from adhiksha.security.auth import Role

router = APIRouter(prefix="/api/v1", tags=["auth"])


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


class WSTicketRequest(BaseModel):
    case_id: str = Field(min_length=1, max_length=120)


@router.post("/auth/login")
def login_officer(
    body: LoginRequest,
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    officer = container.officer_store.authenticate(body.username, body.password)
    if officer is None:
        raise APIError(
            status_code=401,
            error_code="INVALID_CREDENTIALS",
            message="Invalid username or password.",
        )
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
