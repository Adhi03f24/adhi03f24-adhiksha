"""Action plan, draft legal notices, officer approval, PDF, JSON, and STIX 2.1 export endpoints."""

from __future__ import annotations

import datetime as dt
import json
from typing import Any

from fastapi import APIRouter, Depends
from fastapi.responses import FileResponse, JSONResponse

from adhiksha.api.deps import (
    APIError,
    AppContainer,
    AuthenticatedOfficer,
    get_container,
    require_api_key,
    require_roles,
)
from adhiksha.api.http_headers import safe_content_disposition
from adhiksha.ledger.base import sha256_json
from adhiksha.schemas.api import ApproveNoticeRequest
from adhiksha.schemas.enums import ActorType, LedgerEventType

router = APIRouter(prefix="/api/v1/cases", tags=["reports"], dependencies=[Depends(require_api_key)])


@router.get("/{case_id}/action-plan")
def get_action_plan(case_id: str, container: AppContainer = Depends(get_container)) -> dict[str, Any]:
    with container.app_db.session() as conn:
        if conn.execute("SELECT 1 FROM cases WHERE case_id = ?", (case_id,)).fetchone() is None:
            raise APIError(status_code=404, error_code="CASE_NOT_FOUND", message=f"Case '{case_id}' not found.", case_id=case_id)
        row = conn.execute("SELECT * FROM action_plans WHERE case_id = ?", (case_id,)).fetchone()
    if row is None:
        return {"hypothesis": None, "ranked_leads": [], "data_gaps": []}
    return {
        "hypothesis": json.loads(str(row["hypothesis_json"])) if row["hypothesis_json"] else None,
        "ranked_leads": json.loads(str(row["ranked_leads_json"])),
        "data_gaps": json.loads(str(row["data_gaps_json"])),
    }


@router.get("/{case_id}/legal-notices")
def list_legal_notices(case_id: str, container: AppContainer = Depends(get_container)) -> dict[str, Any]:
    with container.app_db.session() as conn:
        if conn.execute("SELECT 1 FROM cases WHERE case_id = ?", (case_id,)).fetchone() is None:
            raise APIError(status_code=404, error_code="CASE_NOT_FOUND", message=f"Case '{case_id}' not found.", case_id=case_id)
        rows = conn.execute(
            "SELECT * FROM draft_notices WHERE case_id = ? ORDER BY notice_id ASC",
            (case_id,),
        ).fetchall()
    items = [
        {
            "notice_id": str(r["notice_id"]),
            "case_id": str(r["case_id"]),
            "authority_type": str(r["authority_type"]),
            "recipient_category": str(r["recipient_category"]),
            "recipient_placeholder": str(r["recipient_placeholder"]),
            "subject": str(r["subject"]),
            "cited_iocs": json.loads(str(r["cited_iocs_json"])),
            "cited_tool_call_ids": json.loads(str(r["cited_tools_json"])),
            "body_markdown": str(r["body_markdown"]),
            "watermark": str(r["watermark"]),
            "approved_by_officer": r["approved_by_officer"],
            "officer_badge_id": r["officer_badge_id"],
            "station_name": r["station_name"],
            "approved_at_utc": r["approved_at_utc"],
        }
        for r in rows
    ]
    return {"items": items}


@router.post("/{case_id}/legal-notices/{notice_id}/approve")
def approve_legal_notice(
    case_id: str,
    notice_id: str,
    body: ApproveNoticeRequest,
    container: AppContainer = Depends(get_container),
    officer: AuthenticatedOfficer = Depends(require_roles("supervisor_approver", "admin")),
) -> dict[str, Any]:
    # Non-repudiation: bind sign-off exclusively to verified JWT principal when authenticated.
    if officer.auth_method in {"local_jwt", "oidc_jwt"}:
        bound_name = officer.full_name
        bound_badge = officer.badge_id
        bound_station = officer.unit_name
        bound_actor = officer.ledger_actor_id
    else:
        bound_name = body.officer_name
        bound_badge = body.officer_badge_id
        bound_station = body.station_name
        bound_actor = body.officer_badge_id

    now_utc = dt.datetime.now(dt.UTC).isoformat()
    with container.app_db.session() as conn:
        row = conn.execute(
            "SELECT * FROM draft_notices WHERE case_id = ? AND notice_id = ?",
            (case_id, notice_id),
        ).fetchone()
        if row is None:
            raise APIError(status_code=404, error_code="NOTICE_NOT_FOUND", message=f"Notice '{notice_id}' not found.", case_id=case_id)
        conn.execute(
            """
            UPDATE draft_notices SET
                approved_by_officer = ?,
                officer_badge_id = ?,
                station_name = ?,
                approved_at_utc = ?
            WHERE case_id = ? AND notice_id = ?
            """,
            (bound_name, bound_badge, bound_station, now_utc, case_id, notice_id),
        )
    entry = container.ledger.append(
        case_id=case_id,
        event_type=LedgerEventType.NOTICE_APPROVAL,
        actor_type=ActorType.OFFICER,
        actor_id=bound_actor,
        tool_call_id=f"approve_{notice_id}",
        input_sha256=sha256_json({"notice_id": notice_id}),
        output_sha256=sha256_json(
            {
                "officer_name": bound_name,
                "officer_badge_id": bound_badge,
                "station_name": bound_station,
            }
        ),
        metadata={
            "notice_id": notice_id,
            "officer_name": bound_name,
            "officer_badge_id": bound_badge,
            "station_name": bound_station,
            "auth_method": officer.auth_method,
        },
    )
    return {
        "notice_id": notice_id,
        "case_id": case_id,
        "approved_by_officer": bound_name,
        "officer_badge_id": bound_badge,
        "station_name": bound_station,
        "approved_at_utc": now_utc,
        "watermark": str(row["watermark"]),
        "ledger_entry_hash": entry.entry_hash,
    }


_ALLOWED_REPORT_COLS = {
    "report_json_art_id",
    "report_pdf_art_id",
    "report_stix_art_id",
}


def _fetch_report_artifact(container: AppContainer, case_id: str, column: str, art_type: str) -> Any:
    if column not in _ALLOWED_REPORT_COLS:
        raise APIError(status_code=400, error_code="INVALID_REPORT_TYPE", message=f"Unsupported report column '{column}'.", case_id=case_id)
    with container.app_db.session() as conn:
        if conn.execute("SELECT 1 FROM cases WHERE case_id = ?", (case_id,)).fetchone() is None:
            raise APIError(status_code=404, error_code="CASE_NOT_FOUND", message=f"Case '{case_id}' not found.", case_id=case_id)
        plan = conn.execute(
            "SELECT report_json_art_id, report_pdf_art_id, report_stix_art_id FROM action_plans WHERE case_id = ?",
            (case_id,),
        ).fetchone()
        aid = plan[column] if plan is not None else None
        if not aid:
            raise APIError(
                status_code=409,
                error_code="REPORT_NOT_READY",
                message=f"{art_type} report has not been generated yet for case '{case_id}'.",
                case_id=case_id,
            )
        art = conn.execute("SELECT * FROM artifacts WHERE artifact_id = ?", (str(aid),)).fetchone()
        if art is None:
            raise APIError(status_code=404, error_code="ARTIFACT_NOT_FOUND", message="Report artifact missing.", case_id=case_id)
    return art, container.vault.resolve_safe(str(art["vault_relpath"]))


@router.get("/{case_id}/report/json")
def download_report_json(case_id: str, container: AppContainer = Depends(get_container)) -> JSONResponse:
    _, path = _fetch_report_artifact(container, case_id, "report_json_art_id", "JSON")
    return JSONResponse(content=json.loads(path.read_text(encoding="utf-8")))


@router.get("/{case_id}/report/pdf")
def download_report_pdf(case_id: str, container: AppContainer = Depends(get_container)) -> FileResponse:
    art, path = _fetch_report_artifact(container, case_id, "report_pdf_art_id", "PDF")
    return FileResponse(
        path=path,
        media_type="application/pdf",
        headers={
            "Content-Disposition": safe_content_disposition("attachment", str(art["filename"])),
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.get("/{case_id}/report/stix")
def download_report_stix(case_id: str, container: AppContainer = Depends(get_container)) -> JSONResponse:
    art, path = _fetch_report_artifact(container, case_id, "report_stix_art_id", "STIX 2.1")
    return JSONResponse(
        content=json.loads(path.read_text(encoding="utf-8")),
        media_type="application/stix+json;version=2.1",
        headers={
            "Content-Disposition": safe_content_disposition("attachment", str(art["filename"])),
            "X-Content-Type-Options": "nosniff",
        },
    )
