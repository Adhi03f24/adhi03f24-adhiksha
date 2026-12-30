"""IOC, reverse-engineering, OCR, OSINT pivot, and safe artifact download endpoints."""

from __future__ import annotations

import json
from typing import Any

from fastapi import APIRouter, Depends, Query
from fastapi.responses import FileResponse

from adhiksha.api.deps import APIError, AppContainer, get_container, require_api_key
from adhiksha.api.http_headers import safe_content_disposition

router = APIRouter(prefix="/api/v1/cases", tags=["forensics"], dependencies=[Depends(require_api_key)])


@router.get("/{case_id}/iocs")
def get_case_iocs(
    case_id: str,
    ioc_type: str | None = Query(default=None),
    confidence: str | None = Query(default=None),
    limit: int = Query(default=200, ge=1, le=1000),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    with container.app_db.session() as conn:
        if conn.execute("SELECT 1 FROM cases WHERE case_id = ?", (case_id,)).fetchone() is None:
            raise APIError(status_code=404, error_code="CASE_NOT_FOUND", message=f"Case '{case_id}' not found.", case_id=case_id)
        rows = conn.execute(
            """
            SELECT * FROM iocs
            WHERE case_id = ?
              AND (? IS NULL OR ioc_type = ?)
              AND (? IS NULL OR confidence = ?)
            LIMIT ?
            """,
            (case_id, ioc_type, ioc_type, confidence, confidence, limit),
        ).fetchall()
    items = [
        {
            "ioc_id": str(r["ioc_id"]),
            "ioc_type": str(r["ioc_type"]),
            "normalized_value": str(r["normalized_value"]),
            "display_value": str(r["display_value"]),
            "raw_value_hash": str(r["raw_value_hash"]),
            "source_artifact_id": r["source_artifact_id"],
            "source_tool_call_id": str(r["source_tool_call_id"]),
            "discovered_by_agent": str(r["discovered_by_agent"]),
            "pivot_depth": int(r["pivot_depth"]),
            "confidence": str(r["confidence"]),
            "provider_mode": str(r["provider_mode"]),
            "first_seen_utc": str(r["first_seen_utc"]),
            "tags": json.loads(str(r["tags_json"])),
            "metadata": json.loads(str(r["metadata_json"])),
        }
        for r in rows
    ]
    return {"case_id": case_id, "total": len(items), "items": items}


@router.get("/{case_id}/re-report")
def get_re_report(case_id: str, container: AppContainer = Depends(get_container)) -> dict[str, Any]:
    with container.app_db.session() as conn:
        if conn.execute("SELECT 1 FROM cases WHERE case_id = ?", (case_id,)).fetchone() is None:
            raise APIError(status_code=404, error_code="CASE_NOT_FOUND", message=f"Case '{case_id}' not found.", case_id=case_id)
        row = conn.execute("SELECT * FROM case_re_reports WHERE case_id = ?", (case_id,)).fetchone()
    if row is None:
        return {
            "case_id": case_id,
            "apk_results": [],
            "web_results": [],
            "image_ocr_results": [],
            "untrusted_firewall_events": [],
        }
    return {
        "case_id": case_id,
        "apk_results": json.loads(str(row["apk_results_json"])),
        "web_results": json.loads(str(row["web_results_json"])),
        "image_ocr_results": json.loads(str(row["image_ocr_json"])),
        "untrusted_firewall_events": json.loads(str(row["firewall_events_json"])),
    }


@router.get("/{case_id}/osint-pivots")
def get_osint_pivots(
    case_id: str,
    depth: int | None = Query(default=None),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    with container.app_db.session() as conn:
        if conn.execute("SELECT 1 FROM cases WHERE case_id = ?", (case_id,)).fetchone() is None:
            raise APIError(status_code=404, error_code="CASE_NOT_FOUND", message=f"Case '{case_id}' not found.", case_id=case_id)
        if depth is not None:
            rows = conn.execute(
                "SELECT * FROM osint_pivots WHERE case_id = ? AND pivot_depth = ? ORDER BY pivot_depth ASC",
                (case_id, depth),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM osint_pivots WHERE case_id = ? ORDER BY pivot_depth ASC",
                (case_id,),
            ).fetchall()
        plan_row = conn.execute("SELECT data_gaps_json FROM action_plans WHERE case_id = ?", (case_id,)).fetchone()
    items = [
        {
            "pivot_id": str(r["pivot_id"]),
            "pivot_depth": int(r["pivot_depth"]),
            "query_ioc_id": str(r["query_ioc_id"]),
            "query_ioc_value": str(r["query_ioc_value"]),
            "adapter_name": str(r["adapter_name"]),
            "tool_name": str(r["tool_name"]),
            "provider_mode": str(r["provider_mode"]),
            "tool_call_id": str(r["tool_call_id"]),
            "summary": str(r["summary"]),
            "discovered_ioc_ids": json.loads(str(r["discovered_iocs_json"])),
            "infra_edges": json.loads(str(r["infra_edges_json"])),
            "raw_evidence_sha256": str(r["raw_evidence_sha256"]),
            "error_code": r["error_code"],
            "duration_ms": int(r["duration_ms"]),
        }
        for r in rows
    ]
    gaps = json.loads(str(plan_row["data_gaps_json"])) if plan_row else []
    return {"case_id": case_id, "total": len(items), "items": items, "data_gaps": gaps}


@router.get("/{case_id}/artifacts/{artifact_id}/download")
def download_artifact(
    case_id: str,
    artifact_id: str,
    container: AppContainer = Depends(get_container),
) -> FileResponse:
    with container.app_db.session() as conn:
        row = conn.execute(
            "SELECT * FROM artifacts WHERE case_id = ? AND artifact_id = ?",
            (case_id, artifact_id),
        ).fetchone()
    if row is None:
        raise APIError(
            status_code=404,
            error_code="ARTIFACT_NOT_FOUND",
            message=f"Artifact '{artifact_id}' not found in case '{case_id}'.",
            case_id=case_id,
        )
    path = container.vault.resolve_safe(str(row["vault_relpath"]))
    art_type = str(row["artifact_type"])
    disposition: Any = "inline" if art_type in {"screenshot", "complaint_image"} else "attachment"
    safe_cd = safe_content_disposition(disposition, str(row["filename"]))
    return FileResponse(
        path=path,
        media_type=str(row["mime_type"]),
        headers={
            "X-Content-Type-Options": "nosniff",
            "Content-Disposition": safe_cd,
            "Content-Security-Policy": "default-src 'none'",
        },
    )
