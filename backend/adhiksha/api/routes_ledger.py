"""Immutable forensic audit ledger query and full hash-chain verification endpoints."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query

from adhiksha.api.deps import (
    AppContainer,
    AuthenticatedOfficer,
    get_container,
    require_api_key,
    require_roles,
)

router = APIRouter(prefix="/api/v1/ledger", tags=["ledger"], dependencies=[Depends(require_api_key)])


@router.get("/cases/{case_id}")
def get_case_ledger(
    case_id: str,
    limit: int = Query(default=200, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    entries = container.ledger.list_entries(case_id=case_id, limit=limit, offset=offset)
    _, head_hash = container.ledger.get_head()
    return {
        "items": [e.model_dump(mode="json") for e in entries],
        "total": len(entries),
        "head_hash": head_hash,
    }


@router.get("/verify")
def verify_ledger(
    case_id: str | None = Query(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    result = container.ledger.verify_integrity(case_id=case_id)
    anchor_valid, anchor_reason, latest_anchor = container.anchor_manager.verify_latest_anchor()
    payload = result.model_dump(mode="json")
    payload["anchor_valid"] = anchor_valid
    payload["anchor_reason"] = anchor_reason
    payload["latest_anchor"] = latest_anchor.to_dict() if latest_anchor else None
    payload["active_key_id"] = container.anchor_manager.key_id
    return payload


@router.post("/anchors/sign")
def sign_ledger_anchor(
    officer: AuthenticatedOfficer = Depends(require_roles("supervisor_approver", "admin")),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    anchor = container.anchor_manager.sign_current_head(actor_id=officer.ledger_actor_id)
    return {
        "anchor": anchor.to_dict(),
        "public_key_b64": container.anchor_manager.public_key_b64(),
        "worm_mirror": anchor.worm_mirror,
    }


@router.get("/anchors")
def list_ledger_anchors(
    limit: int = Query(default=50, ge=1, le=500),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    anchors = container.anchor_manager.list_anchors(limit=limit)
    return {
        "items": [a.to_dict() for a in anchors],
        "total": len(anchors),
        "active_key_id": container.anchor_manager.key_id,
        "public_key_b64": container.anchor_manager.public_key_b64(),
    }
