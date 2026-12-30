"""Case CRUD, APK/PDF/screenshot upload, Safe Demo loaders, run, HITL resume, and cancel routes."""

from __future__ import annotations

import datetime as dt
import json
import mimetypes
import tempfile
import uuid
from pathlib import Path
from typing import Any

from demo_fixtures.generator import DEFAULT_OUT_DIR, generate_all
from fastapi import APIRouter, Depends, File, Form, Query, UploadFile

from adhiksha.api.deps import (
    APIError,
    AppContainer,
    AuthenticatedOfficer,
    get_container,
    require_api_key,
    require_roles,
)
from adhiksha.ledger.base import sha256_json, sha256_text
from adhiksha.ledger.vault import StoredBlob
from adhiksha.schemas.action import HitlGateRecord
from adhiksha.schemas.api import CreateCaseRequest, ResumeHitlRequest, RunCaseRequest
from adhiksha.schemas.enums import (
    ActorType,
    CaseStatus,
    ConfidenceLevel,
    ExecutionMode,
    IOCType,
    LedgerEventType,
    ProviderMode,
)
from adhiksha.security.ioc_validator import validate_ioc

router = APIRouter(prefix="/api/v1/cases", tags=["cases"], dependencies=[Depends(require_api_key)])

_UPLOAD_CHUNK_BYTES = 1024 * 1024  # 1 MiB streaming cap chunk size

_FIXTURES_DIR = Path(__file__).resolve().parents[3] / "demo_fixtures" / "cases"
_DEMO_MAP = {
    "DEMO-2026-001": "demo_001_utility_apk.json",
    "DEMO-2026-002": "demo_002_echallan_url.json",
    "DEMO-2026-003": "demo_003_task_scam.json",
}
_IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".webp"}


def _resolve_officer_actor(officer: AuthenticatedOfficer, requested_officer_id: str) -> str:
    """Bind actor_id strictly to verified JWT principal when authenticated; avoid spoofable body fields."""
    if officer.auth_method in {"local_jwt", "oidc_jwt"}:
        return officer.ledger_actor_id
    return requested_officer_id.strip() or officer.ledger_actor_id


def _insert_case_row(
    container: AppContainer,
    *,
    case_id: str,
    title: str,
    complaint_text: str,
    seed_url: str | None,
    officer_id: str,
    execution_mode: ExecutionMode,
    investigating_unit: str = "Cyber Crime Police Station",
    priority: str = "high",
    auth_method: str | None = None,
) -> tuple[str, int]:
    now_utc = dt.datetime.now(dt.UTC).isoformat()
    norm_priority = priority.lower().strip()
    if norm_priority not in {"critical", "high", "normal", "low"}:
        norm_priority = "high"
    meta: dict[str, Any] = {
        "title": title,
        "execution_mode": execution_mode.value,
        "investigating_unit": investigating_unit,
        "priority": norm_priority,
    }
    if auth_method:
        meta["auth_method"] = auth_method
    entry = container.ledger.append(
        case_id=case_id,
        event_type=LedgerEventType.INTAKE,
        actor_type=ActorType.OFFICER,
        actor_id=officer_id,
        tool_call_id=f"create_{case_id}",
        input_sha256=sha256_text(f"{case_id}|{title}|{seed_url or ''}"),
        output_sha256=sha256_json({"case_id": case_id, "status": CaseStatus.CREATED.value}),
        metadata=meta,
    )
    with container.app_db.session() as conn:
        conn.execute(
            """
            INSERT INTO cases (
                case_id, title, execution_mode, status, crime_category, crime_confidence,
                officer_id, investigating_unit, priority, raw_complaint_text, seed_url,
                created_at_utc, updated_at_utc
            ) VALUES (?, ?, ?, ?, 'unknown', 'unverified', ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                case_id,
                title,
                execution_mode.value,
                CaseStatus.CREATED.value,
                officer_id,
                investigating_unit.strip() or "Cyber Crime Police Station",
                norm_priority,
                complaint_text,
                seed_url,
                now_utc,
                now_utc,
            ),
        )
    container.event_bus.publish(
        case_id=case_id,
        event_type="case.status_changed",
        agent="intake_api",
        payload={"status": CaseStatus.CREATED.value, "title": title, "priority": norm_priority},
        ledger_entry_hash=entry.entry_hash,
    )
    return now_utc, entry.seq_id


def _insert_seed_iocs(
    container: AppContainer,
    case_id: str,
    seed_iocs: list[dict[str, str]],
    exec_mode: ExecutionMode,
) -> None:
    now_utc = dt.datetime.now(dt.UTC).isoformat()
    pmode = ProviderMode.DEMO_FIXTURE if exec_mode == ExecutionMode.DEMO else ProviderMode.LIVE
    with container.app_db.session() as conn:
        for item in seed_iocs:
            raw_type = str(item.get("type", "")).lower().strip()
            raw_val = str(item.get("value", "")).strip()
            if raw_type not in IOCType._value2member_map_ or not raw_val:
                continue
            v = validate_ioc(IOCType(raw_type), raw_val, execution_mode=exec_mode)
            if v is None:
                continue
            conn.execute(
                """
                INSERT OR IGNORE INTO iocs (
                    case_id, ioc_id, ioc_type, normalized_value, display_value,
                    raw_value_hash, source_tool_call_id, discovered_by_agent,
                    pivot_depth, confidence, provider_mode, first_seen_utc,
                    tags_json, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, 'intake_seed', 'intake_seed', 0, ?, ?, ?, '["seed"]', '{}')
                """,
                (
                    case_id,
                    v.ioc_id,
                    v.ioc_type.value,
                    v.normalized_value,
                    v.display_value,
                    v.raw_value_hash,
                    ConfidenceLevel.CONFIRMED.value,
                    pmode.value,
                    now_utc,
                ),
            )


def _record_artifact_blob(
    container: AppContainer,
    *,
    case_id: str,
    filename: str,
    artifact_type: str,
    mime_type: str,
    blob: StoredBlob,
    officer_id: str,
    auth_method: str | None = None,
) -> dict[str, Any]:
    art_id = f"art_{uuid.uuid4().hex[:12]}"
    now_utc = dt.datetime.now(dt.UTC).isoformat()
    meta: dict[str, Any] = {"filename": filename, "artifact_type": artifact_type, "size_bytes": blob.size_bytes}
    if auth_method:
        meta["auth_method"] = auth_method
    entry = container.ledger.append(
        case_id=case_id,
        event_type=LedgerEventType.INTAKE,
        actor_type=ActorType.OFFICER,
        actor_id=officer_id,
        tool_call_id=f"upload_{art_id}",
        input_sha256=blob.sha256,
        output_sha256=blob.sha256,
        artifact_sha256=blob.sha256,
        metadata=meta,
    )
    with container.app_db.session() as conn:
        conn.execute(
            """
            INSERT INTO artifacts (
                artifact_id, case_id, filename, artifact_type, mime_type,
                size_bytes, sha256, md5, sha1, vault_relpath,
                intake_timestamp_utc, officer_id, custody_ledger_seq
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                art_id,
                case_id,
                filename,
                artifact_type,
                mime_type,
                blob.size_bytes,
                blob.sha256,
                blob.md5,
                blob.sha1,
                blob.vault_relpath,
                now_utc,
                officer_id,
                entry.seq_id,
            ),
        )
    return {
        "artifact_id": art_id,
        "case_id": case_id,
        "filename": filename,
        "artifact_type": artifact_type,
        "mime_type": mime_type,
        "size_bytes": blob.size_bytes,
        "sha256": blob.sha256,
        "md5": blob.md5,
        "sha1": blob.sha1,
        "custody_ledger_seq": entry.seq_id,
    }


def _store_artifact_row(
    container: AppContainer,
    *,
    case_id: str,
    filename: str,
    artifact_type: str,
    mime_type: str,
    data: bytes,
    officer_id: str,
) -> dict[str, Any]:
    blob = container.vault.put_bytes(data)
    return _record_artifact_blob(
        container,
        case_id=case_id,
        filename=filename,
        artifact_type=artifact_type,
        mime_type=mime_type,
        blob=blob,
        officer_id=officer_id,
    )


def _case_exists(container: AppContainer, case_id: str) -> bool:
    with container.app_db.session() as conn:
        return conn.execute("SELECT 1 FROM cases WHERE case_id = ?", (case_id,)).fetchone() is not None


@router.post("", status_code=201)
async def create_case(
    body: CreateCaseRequest,
    container: AppContainer = Depends(get_container),
    officer: AuthenticatedOfficer = Depends(require_roles("investigator", "supervisor_approver", "admin")),
) -> dict[str, Any]:
    exec_mode = ExecutionMode(container.settings.execution_mode)
    actor_id = _resolve_officer_actor(officer, body.officer_id)
    case_id = f"CASE-{dt.datetime.now(dt.UTC).year}-{uuid.uuid4().hex[:6].upper()}"
    title = body.title or f"Investigation {case_id}"
    _, seq = _insert_case_row(
        container,
        case_id=case_id,
        title=title,
        complaint_text=body.complaint_text,
        seed_url=body.seed_url,
        officer_id=actor_id,
        execution_mode=exec_mode,
        investigating_unit=body.investigating_unit,
        priority=body.priority,
        auth_method=officer.auth_method,
    )
    _insert_seed_iocs(
        container,
        case_id,
        [{"type": s.type, "value": s.value} for s in body.seed_iocs],
        exec_mode,
    )
    if body.auto_run:
        container.runner.start_background_run(case_id)
    return {
        "case_id": case_id,
        "status": CaseStatus.QUEUED.value if body.auto_run else CaseStatus.CREATED.value,
        "artifacts": [],
        "ledger_seq": seq,
    }


def _validate_upload_magic_bytes(ext: str, header: bytes) -> str | None:
    """Validate file magic bytes against extension; return error message if spoofed/invalid."""
    if ext == ".apk":
        if not header.startswith(b"PK\x03\x04"):
            return "File content does not match Android APK/ZIP magic header (expected PK\\x03\\x04)."
    elif ext == ".pdf":
        if not header.startswith(b"%PDF-"):
            return "File content does not match PDF magic header (expected %PDF-)."
    elif ext == ".png":
        if not header.startswith(b"\x89PNG\r\n\x1a\n"):
            return "File content does not match PNG magic header."
    elif ext in {".jpg", ".jpeg"}:
        if not header.startswith(b"\xff\xd8\xff"):
            return "File content does not match JPEG magic header."
    elif ext == ".webp" and not (len(header) >= 12 and header[:4] == b"RIFF" and header[8:12] == b"WEBP"):
        return "File content does not match WebP magic header (expected RIFF...WEBP)."
    return None


@router.post("/upload", status_code=201)
async def upload_case_artifact(
    file: UploadFile = File(...),
    title: str = Form(default=""),
    complaint_text: str = Form(default=""),
    officer_id: str = Form(default="operator_local"),
    investigating_unit: str = Form(default="Cyber Crime Police Station"),
    priority: str = Form(default="high"),
    auto_run: bool = Form(default=False),
    container: AppContainer = Depends(get_container),
    officer: AuthenticatedOfficer = Depends(require_roles("investigator", "supervisor_approver", "admin")),
) -> dict[str, Any]:
    filename = Path(file.filename or "upload.bin").name
    ext = Path(filename).suffix.lower()
    if ext == ".apk":
        artifact_type = "apk"
        max_bytes = container.settings.apk_max_upload_mb * 1024 * 1024
        mime = "application/vnd.android.package-archive"
    elif ext == ".pdf":
        artifact_type = "pdf"
        max_bytes = container.settings.apk_max_upload_mb * 1024 * 1024
        mime = "application/pdf"
    elif ext in _IMAGE_EXTS:
        artifact_type = "complaint_image"
        max_bytes = container.settings.image_max_upload_mb * 1024 * 1024
        mime = mimetypes.guess_type(filename)[0] or "image/png"
    else:
        raise APIError(
            status_code=415,
            error_code="UNSUPPORTED_MEDIA_TYPE",
            message=f"Unsupported upload extension '{ext}'. Allowed: .apk, .pdf, .png, .jpg, .jpeg, .webp",
        )

    # P0-3: Bounded streaming upload in 1 MiB chunks — aborts immediately with 413 before full RAM buffering.
    staging_path: Path | None = None
    total_bytes = 0
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=str(container.settings.storage_root),
            prefix="upload_",
            suffix=".part",
            delete=False,
        ) as tmp_fh:
            staging_path = Path(tmp_fh.name)
            while True:
                chunk = await file.read(_UPLOAD_CHUNK_BYTES)
                if not chunk:
                    break
                if total_bytes == 0:
                    magic_err = _validate_upload_magic_bytes(ext, chunk[:16])
                    if magic_err:
                        raise APIError(
                            status_code=400,
                            error_code="INVALID_FILE_MAGIC",
                            message=magic_err,
                        )
                total_bytes += len(chunk)
                if total_bytes > max_bytes:
                    raise APIError(
                        status_code=413,
                        error_code="FILE_TOO_LARGE",
                        message=f"Uploaded file exceeds max limit of {max_bytes} bytes.",
                    )
                tmp_fh.write(chunk)

        if total_bytes == 0:
            raise APIError(status_code=400, error_code="EMPTY_FILE", message="Uploaded file is empty.")

        actor_id = _resolve_officer_actor(officer, officer_id)
        exec_mode = ExecutionMode(container.settings.execution_mode)
        case_id = f"CASE-{dt.datetime.now(dt.UTC).year}-{uuid.uuid4().hex[:6].upper()}"
        _, seq = _insert_case_row(
            container,
            case_id=case_id,
            title=title or f"Upload: {filename}",
            complaint_text=complaint_text,
            seed_url=None,
            officer_id=actor_id,
            execution_mode=exec_mode,
            investigating_unit=investigating_unit,
            priority=priority,
            auth_method=officer.auth_method,
        )
        blob = container.vault.put_staged_file(staging_path)
        staging_path = None  # consumed by vault
        art = _record_artifact_blob(
            container,
            case_id=case_id,
            filename=filename,
            artifact_type=artifact_type,
            mime_type=mime,
            blob=blob,
            officer_id=actor_id,
            auth_method=officer.auth_method,
        )
    finally:
        if staging_path is not None:
            staging_path.unlink(missing_ok=True)
        await file.close()

    if auto_run:
        container.runner.start_background_run(case_id)
    return {
        "case_id": case_id,
        "artifact": art,
        "status": CaseStatus.QUEUED.value if auto_run else CaseStatus.CREATED.value,
        "ledger_seq": seq,
    }


def _load_single_demo_fixture(container: AppContainer, fixture_id: str) -> str:
    if container.settings.execution_mode != "demo":
        raise APIError(
            status_code=403,
            error_code="DEMO_MODE_REQUIRED",
            message="Demo fixtures can only be loaded when EXECUTION_MODE=demo.",
        )
    filename = _DEMO_MAP.get(fixture_id.upper())
    if not filename:
        raise APIError(
            status_code=404,
            error_code="FIXTURE_NOT_FOUND",
            message=f"Unknown demo fixture '{fixture_id}'.",
        )
    meta = json.loads((_FIXTURES_DIR / filename).read_text(encoding="utf-8"))
    case_id = str(meta["case_id"])
    if _case_exists(container, case_id):
        return case_id

    generated = generate_all(DEFAULT_OUT_DIR)
    _insert_case_row(
        container,
        case_id=case_id,
        title=str(meta["title"]),
        complaint_text=str(meta.get("complaint_text", "")),
        seed_url=meta.get("seed_url"),
        officer_id=str(meta.get("officer_id", "demo_io_cyberdome_01")),
        execution_mode=ExecutionMode.DEMO,
    )
    _insert_seed_iocs(container, case_id, list(meta.get("seed_iocs", [])), ExecutionMode.DEMO)

    art_file = meta.get("artifact_file")
    if art_file == "kseb_bill_kyc_demo.apk":
        _store_artifact_row(
            container,
            case_id=case_id,
            filename=art_file,
            artifact_type="apk",
            mime_type="application/vnd.android.package-archive",
            data=generated.apk_path.read_bytes(),
            officer_id=str(meta.get("officer_id", "demo_io_cyberdome_01")),
        )
    elif art_file == "demo_003_upi_receipt.png":
        _store_artifact_row(
            container,
            case_id=case_id,
            filename=art_file,
            artifact_type="complaint_image",
            mime_type="image/png",
            data=generated.receipt_png_path.read_bytes(),
            officer_id=str(meta.get("officer_id", "demo_io_cyberdome_01")),
        )
    return case_id


@router.post("/demo/load-all-syndicate", status_code=201)
async def load_all_demo_syndicate(
    auto_run: bool = Query(default=False),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    case_ids = [_load_single_demo_fixture(container, fid) for fid in _DEMO_MAP]
    if auto_run:
        for cid in case_ids:
            if not container.runner.is_running(cid):
                container.runner.start_background_run(cid)
    return {"case_ids": case_ids, "auto_run": auto_run}


@router.post("/demo/{fixture_id}", status_code=201)
async def load_demo_fixture(
    fixture_id: str,
    auto_run: bool = Query(default=False),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    case_id = _load_single_demo_fixture(container, fixture_id)
    if auto_run and not container.runner.is_running(case_id):
        container.runner.start_background_run(case_id)
    return {
        "case_id": case_id,
        "fixture_id": fixture_id.upper(),
        "status": CaseStatus.QUEUED.value if auto_run else CaseStatus.CREATED.value,
    }


_ALLOWED_SORT_SQL = {
    "created_desc": "created_at_utc DESC",
    "updated_desc": "updated_at_utc DESC",
    "priority_desc": "CASE priority WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'normal' THEN 3 ELSE 4 END ASC, created_at_utc DESC",
    "score_desc": "COALESCE(attribution_score, -1) DESC, created_at_utc DESC",
}


@router.get("")
def list_cases(
    status: str | None = Query(default=None),
    crime_category: str | None = Query(default=None),
    unit: str | None = Query(default=None),
    priority: str | None = Query(default=None),
    sort_by: str = Query(default="created_desc"),
    include_archived: bool = Query(default=False),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    container: AppContainer = Depends(get_container),
) -> dict[str, Any]:
    inc_arch = 1 if include_archived else 0
    order_sql = _ALLOWED_SORT_SQL.get(sort_by, "created_at_utc DESC")
    with container.app_db.session() as conn:
        total = int(
            conn.execute(
                """
                SELECT COUNT(*) AS c FROM cases
                WHERE (? = 1 OR archived = 0)
                  AND (? IS NULL OR status = ?)
                  AND (? IS NULL OR crime_category = ?)
                  AND (? IS NULL OR investigating_unit = ?)
                  AND (? IS NULL OR priority = ?)
                """,
                (inc_arch, status, status, crime_category, crime_category, unit, unit, priority, priority),
            ).fetchone()["c"]
        )
        rows = conn.execute(
            f"""
            SELECT * FROM cases
            WHERE (? = 1 OR archived = 0)
              AND (? IS NULL OR status = ?)
              AND (? IS NULL OR crime_category = ?)
              AND (? IS NULL OR investigating_unit = ?)
              AND (? IS NULL OR priority = ?)
            ORDER BY {order_sql} LIMIT ? OFFSET ?
            """,  # noqa: S608 — order_sql is strictly allowlisted from _ALLOWED_SORT_SQL
            (inc_arch, status, status, crime_category, crime_category, unit, unit, priority, priority, limit, offset),
        ).fetchall()
        items: list[dict[str, Any]] = []
        for r in rows:
            cid = str(r["case_id"])
            ioc_cnt = int(conn.execute("SELECT COUNT(*) AS c FROM iocs WHERE case_id = ?", (cid,)).fetchone()["c"])
            art_cnt = int(conn.execute("SELECT COUNT(*) AS c FROM artifacts WHERE case_id = ?", (cid,)).fetchone()["c"])
            pending = json.loads(str(r["pending_hitl_json"])) if r["pending_hitl_json"] else None
            keys = set(r.keys())
            items.append(
                {
                    "case_id": cid,
                    "title": str(r["title"]),
                    "execution_mode": str(r["execution_mode"]),
                    "status": str(r["status"]),
                    "crime_category": str(r["crime_category"]),
                    "officer_id": str(r["officer_id"]),
                    "investigating_unit": str(r["investigating_unit"]) if "investigating_unit" in keys and r["investigating_unit"] else "Cyber Crime Police Station",
                    "priority": str(r["priority"]) if "priority" in keys and r["priority"] else "high",
                    "primary_syndicate_id": r["primary_syndicate_id"],
                    "ioc_count": ioc_cnt,
                    "artifact_count": art_cnt,
                    "attribution_score": r["attribution_score"],
                    "pending_hitl_gate": pending,
                    "archived": bool(r["archived"]),
                    "created_at_utc": str(r["created_at_utc"]),
                    "updated_at_utc": str(r["updated_at_utc"]),
                }
            )
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get("/{case_id}")
def get_case(case_id: str, container: AppContainer = Depends(get_container)) -> dict[str, Any]:
    with container.app_db.session() as conn:
        row = conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
        if row is None:
            raise APIError(status_code=404, error_code="CASE_NOT_FOUND", message=f"Case '{case_id}' not found.", case_id=case_id)
        arts = [dict(r) for r in conn.execute("SELECT * FROM artifacts WHERE case_id = ?", (case_id,)).fetchall()]
        ioc_cnt = int(conn.execute("SELECT COUNT(*) AS c FROM iocs WHERE case_id = ?", (case_id,)).fetchone()["c"])
        hitl_rows = [dict(r) for r in conn.execute("SELECT * FROM hitl_decisions WHERE case_id = ? ORDER BY id ASC", (case_id,)).fetchall()]
    head_seq, head_hash = container.ledger.get_head()
    pending = HitlGateRecord.model_validate_json(str(row["pending_hitl_json"])).model_dump(mode="json") if row["pending_hitl_json"] else None
    keys = set(row.keys())
    return {
        "case_id": str(row["case_id"]),
        "title": str(row["title"]),
        "execution_mode": str(row["execution_mode"]),
        "status": str(row["status"]),
        "crime_category": str(row["crime_category"]),
        "crime_confidence": str(row["crime_confidence"]),
        "officer_id": str(row["officer_id"]),
        "investigating_unit": str(row["investigating_unit"]) if "investigating_unit" in keys and row["investigating_unit"] else "Cyber Crime Police Station",
        "priority": str(row["priority"]) if "priority" in keys and row["priority"] else "high",
        "raw_complaint_text": str(row["raw_complaint_text"]),
        "seed_url": row["seed_url"],
        "primary_syndicate_id": row["primary_syndicate_id"],
        "attribution_score": row["attribution_score"],
        "ioc_count": ioc_cnt,
        "artifacts": arts,
        "pending_hitl_gate": pending,
        "hitl_decisions": hitl_rows,
        "archived": bool(row["archived"]),
        "created_at_utc": str(row["created_at_utc"]),
        "updated_at_utc": str(row["updated_at_utc"]),
        "ledger_head_seq": head_seq,
        "ledger_head_hash": head_hash,
    }


@router.post("/{case_id}/run", status_code=202)
async def run_case(
    case_id: str,
    body: RunCaseRequest | None = None,
    container: AppContainer = Depends(get_container),
    _officer: AuthenticatedOfficer = Depends(require_roles("investigator", "supervisor_approver", "admin")),
) -> dict[str, Any]:
    if not _case_exists(container, case_id):
        raise APIError(status_code=404, error_code="CASE_NOT_FOUND", message=f"Case '{case_id}' not found.", case_id=case_id)
    if container.runner.is_running(case_id):
        raise APIError(status_code=409, error_code="CASE_ALREADY_RUNNING", message=f"Case '{case_id}' is already running.", case_id=case_id)
    req = body or RunCaseRequest()
    container.runner.start_background_run(case_id, max_pivot_depth=req.max_pivot_depth)
    return {"case_id": case_id, "status": CaseStatus.QUEUED.value, "ws_url": f"/ws/cases/{case_id}/stream"}


@router.post("/{case_id}/recover-resume", status_code=202)
async def recover_resume_case(
    case_id: str,
    container: AppContainer = Depends(get_container),
    _officer: AuthenticatedOfficer = Depends(require_roles("investigator", "supervisor_approver", "admin")),
) -> dict[str, Any]:
    """P1-6: Resume a 'partial' orphaned case from its latest saved LangGraph checkpoint."""
    with container.app_db.session() as conn:
        row = conn.execute("SELECT status FROM cases WHERE case_id = ?", (case_id,)).fetchone()
    if row is None:
        raise APIError(status_code=404, error_code="CASE_NOT_FOUND", message=f"Case '{case_id}' not found.", case_id=case_id)
    if container.runner.is_running(case_id):
        raise APIError(status_code=409, error_code="CASE_ALREADY_RUNNING", message=f"Case '{case_id}' is already running.", case_id=case_id)
    if str(row["status"]) not in {CaseStatus.PARTIAL.value, CaseStatus.FAILED.value}:
        raise APIError(
            status_code=409,
            error_code="NOT_RECOVERABLE",
            message=f"Case '{case_id}' status '{row['status']}' is not eligible for checkpoint recovery.",
            case_id=case_id,
        )
    container.runner.start_background_recover_resume(case_id)
    return {"case_id": case_id, "status": CaseStatus.RUNNING.value}


@router.post("/{case_id}/resume", status_code=202)
async def resume_case_hitl(
    case_id: str,
    body: ResumeHitlRequest,
    container: AppContainer = Depends(get_container),
    officer: AuthenticatedOfficer = Depends(require_roles("investigator", "supervisor_approver", "admin")),
) -> dict[str, Any]:
    with container.app_db.session() as conn:
        row = conn.execute("SELECT status, pending_hitl_json FROM cases WHERE case_id = ?", (case_id,)).fetchone()
    if row is None:
        raise APIError(status_code=404, error_code="CASE_NOT_FOUND", message=f"Case '{case_id}' not found.", case_id=case_id)
    if str(row["status"]) != CaseStatus.AWAITING_APPROVAL.value or not row["pending_hitl_json"]:
        raise APIError(
            status_code=409,
            error_code="NOT_AWAITING_APPROVAL",
            message=f"Case '{case_id}' is not paused at a HITL approval gate.",
            case_id=case_id,
        )
    pending = HitlGateRecord.model_validate_json(str(row["pending_hitl_json"]))
    if pending.gate_name != body.gate_name:
        raise APIError(
            status_code=409,
            error_code="HITL_GATE_MISMATCH",
            message=f"Expected gate '{pending.gate_name}', got '{body.gate_name}'.",
            case_id=case_id,
        )
    if body.gate_name == "legal_notice_approval_gate" and not officer.has_role(("supervisor_approver", "admin")):
        raise APIError(
            status_code=403,
            error_code="FORBIDDEN",
            message="Approving legal_notice_approval_gate requires 'supervisor_approver' or 'admin' role.",
            case_id=case_id,
        )
    actor_id = _resolve_officer_actor(officer, body.officer_id)
    payload = {
        "decision": body.decision,
        "approved_item_ids": body.approved_item_ids,
        "osint_hop_approval_scope": body.osint_hop_approval_scope,
        "officer_id": actor_id,
        "auth_method": officer.auth_method,
        "note": body.note,
    }
    container.runner.start_background_resume(case_id, payload)
    head_seq, _ = container.ledger.get_head()
    return {
        "case_id": case_id,
        "gate_name": body.gate_name,
        "decision": body.decision,
        "osint_hop_approval_scope": body.osint_hop_approval_scope,
        "officer_id": actor_id,
        "status": CaseStatus.RUNNING.value,
        "ledger_seq": head_seq,
    }


@router.post("/{case_id}/cancel")
def cancel_case(
    case_id: str,
    container: AppContainer = Depends(get_container),
    _officer: AuthenticatedOfficer = Depends(require_roles("investigator", "supervisor_approver", "admin")),
) -> dict[str, Any]:
    if not _case_exists(container, case_id):
        raise APIError(status_code=404, error_code="CASE_NOT_FOUND", message=f"Case '{case_id}' not found.", case_id=case_id)
    container.runner.cancel(case_id)
    return {"case_id": case_id, "status": CaseStatus.CANCELLED.value}


@router.delete("/{case_id}")
def archive_case(
    case_id: str,
    container: AppContainer = Depends(get_container),
    officer: AuthenticatedOfficer = Depends(require_roles("admin")),
) -> dict[str, Any]:
    if not _case_exists(container, case_id):
        raise APIError(status_code=404, error_code="CASE_NOT_FOUND", message=f"Case '{case_id}' not found.", case_id=case_id)
    with container.app_db.session() as conn:
        conn.execute(
            "UPDATE cases SET archived = 1, updated_at_utc = ? WHERE case_id = ?",
            (dt.datetime.now(dt.UTC).isoformat(), case_id),
        )
    container.ledger.append(
        case_id=case_id,
        event_type=LedgerEventType.CASE_ARCHIVE,
        actor_type=ActorType.OFFICER,
        actor_id=officer.ledger_actor_id,
        tool_call_id=f"archive_{case_id}",
        input_sha256=sha256_text(case_id),
        output_sha256=sha256_json({"archived": True}),
        metadata={"auth_method": officer.auth_method},
    )
    return {"case_id": case_id, "archived": True}
