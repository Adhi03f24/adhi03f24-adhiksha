"""Node 1 — Intake & Triage Agent (hashes, OCR/vision intake, firewall, MO classification)."""

from __future__ import annotations

import asyncio
import datetime as dt
import uuid
from typing import Any

from pydantic import BaseModel, field_validator

from adhiksha.api.events import EventBus
from adhiksha.config import Settings
from adhiksha.ledger.base import ForensicLedger, sha256_json, sha256_text
from adhiksha.ledger.vault import EvidenceVault
from adhiksha.llm.prompts.intake_prompt import INTAKE_SYSTEM_PROMPT
from adhiksha.llm.router import build_llm
from adhiksha.llm.structured import invoke_structured_safe
from adhiksha.schemas.action import DataGapItem
from adhiksha.schemas.artifacts import IOCRecord, UntrustedTextWrapper
from adhiksha.schemas.enums import (
    ActorType,
    ConfidenceLevel,
    CrimeCategory,
    ExecutionMode,
    IOCType,
    LedgerEventType,
    ProviderMode,
)
from adhiksha.schemas.ledger import LedgerRef
from adhiksha.schemas.state import InvestigationState
from adhiksha.security.firewall import sanitize_untrusted_text
from adhiksha.security.image_ocr import extract_text_from_image
from adhiksha.security.ioc_validator import extract_iocs_from_text, validate_ioc


class _IntakeClassificationOutput(BaseModel):
    crime_category: str
    confidence: str
    rationale: str

    @field_validator("confidence", mode="before")
    @classmethod
    def _coerce_confidence(cls, v: Any) -> str:
        if isinstance(v, (int, float)):
            score = float(v)
            if score >= 0.8:
                return "high"
            if score >= 0.5:
                return "medium"
            return "low"
        return str(v)


def _safe_crime_category(raw: str) -> CrimeCategory:
    try:
        return CrimeCategory(raw.strip().lower())
    except ValueError:
        return CrimeCategory.UNKNOWN


def _safe_confidence(raw: str) -> ConfidenceLevel:
    try:
        return ConfidenceLevel(raw.strip().lower())
    except ValueError:
        return ConfidenceLevel.MEDIUM


async def run_intake_agent(
    state: InvestigationState,
    *,
    settings: Settings,
    vault: EvidenceVault,
    ledger: ForensicLedger,
    event_bus: EventBus,
) -> dict[str, Any]:
    case_id = state["case_id"]
    exec_mode: ExecutionMode = state["execution_mode"]
    event_bus.publish(case_id=case_id, event_type="agent.started", agent="intake_agent")

    new_iocs: list[IOCRecord] = []
    wrappers: list[UntrustedTextWrapper] = []
    ocr_results: list[dict[str, Any]] = list(state.get("image_ocr_results", []))
    gaps: list[DataGapItem] = []
    refs: list[LedgerRef] = []

    now_utc = dt.datetime.now(dt.UTC)
    pmode = ProviderMode.DEMO_FIXTURE if exec_mode == ExecutionMode.DEMO else ProviderMode.LIVE

    # 1. Sanitize complaint text and extract deterministic IOCs.
    complaint_text = state.get("raw_complaint_text", "")
    intake_tc = f"tc_intake_{uuid.uuid4().hex[:8]}"
    complaint_wrapper = sanitize_untrusted_text(
        complaint_text,
        source_id=f"case:{case_id}:complaint",
        tool_call_id=intake_tc,
    )
    if complaint_text:
        wrappers.append(complaint_wrapper)
        if complaint_wrapper.injection_flags:
            event_bus.publish(
                case_id=case_id,
                event_type="security.injection_detected",
                agent="intake_agent",
                payload={
                    "source_id": complaint_wrapper.source_id,
                    "flags": complaint_wrapper.injection_flags,
                    "sanitized_sha256": sha256_text(complaint_wrapper.sanitized_text),
                },
            )
        new_iocs.extend(
            extract_iocs_from_text(
                complaint_wrapper.sanitized_text,
                source_tool_call_id=intake_tc,
                discovered_by_agent="intake_agent",
                execution_mode=exec_mode,
                provider_mode=pmode,
                confidence=ConfidenceLevel.HIGH,
            )
        )

    # 2. Validate explicit seed_url and seed_iocs_input.
    if state.get("seed_url"):
        val_url = validate_ioc(IOCType.URL, str(state["seed_url"]), execution_mode=exec_mode)
        if val_url:
            new_iocs.append(
                IOCRecord(
                    ioc_id=val_url.ioc_id,
                    ioc_type=val_url.ioc_type,
                    normalized_value=val_url.normalized_value,
                    display_value=val_url.display_value,
                    raw_value_hash=val_url.raw_value_hash,
                    source_tool_call_id=intake_tc,
                    discovered_by_agent="intake_agent",
                    confidence=ConfidenceLevel.CONFIRMED,
                    provider_mode=pmode,
                    first_seen_utc=now_utc,
                    tags=["seed"],
                )
            )

    for seed in state.get("seed_iocs_input", []):
        raw_type = str(seed.get("type", "")).lower().strip()
        raw_val = str(seed.get("value", "")).strip()
        if raw_type not in IOCType._value2member_map_ or not raw_val:
            continue
        validated = validate_ioc(IOCType(raw_type), raw_val, execution_mode=exec_mode)
        if validated:
            new_iocs.append(
                IOCRecord(
                    ioc_id=validated.ioc_id,
                    ioc_type=validated.ioc_type,
                    normalized_value=validated.normalized_value,
                    display_value=validated.display_value,
                    raw_value_hash=validated.raw_value_hash,
                    source_tool_call_id=intake_tc,
                    discovered_by_agent="intake_agent",
                    confidence=ConfidenceLevel.CONFIRMED,
                    provider_mode=pmode,
                    first_seen_utc=now_utc,
                    tags=["seed"],
                )
            )

    # 3. Screenshot / image intake via local OCR + optional Vision LLM fallback + Firewall.
    for art in state.get("artifacts", []):
        if art.artifact_type != "complaint_image":
            continue
        ocr_tc = f"tc_ocr_{uuid.uuid4().hex[:8]}"
        try:
            blob_path = vault.resolve_safe(art.vault_relpath)
            img_bytes = blob_path.read_bytes()
            ocr_out = await asyncio.to_thread(
                extract_text_from_image,
                img_bytes,
                artifact_id=art.artifact_id,
                source_tool_call_id=ocr_tc,
                ocr_backend=settings.ocr_backend,
                execution_mode=exec_mode,
                max_upload_mb=settings.image_max_upload_mb,
                settings=settings,
            )
            wrapper = ocr_out.untrusted_wrapper
            wrappers.append(wrapper)
            if wrapper.injection_flags:
                event_bus.publish(
                    case_id=case_id,
                    event_type="security.injection_detected",
                    agent="intake_agent",
                    payload={
                        "source_id": wrapper.source_id,
                        "flags": wrapper.injection_flags,
                        "sanitized_sha256": sha256_text(wrapper.sanitized_text),
                    },
                )
            ocr_entry = ledger.append(
                case_id=case_id,
                event_type=LedgerEventType.OCR_EXTRACT,
                actor_type=ActorType.AGENT,
                actor_id="intake_agent",
                tool_call_id=ocr_tc,
                input_sha256=art.sha256,
                output_sha256=wrapper.raw_sha256,
                artifact_sha256=art.sha256,
                metadata={
                    "engine": ocr_out.engine,
                    "provider_mode": ocr_out.provider_mode.value,
                    "extracted_utrs": ocr_out.extracted_utrs,
                    "extracted_upis": ocr_out.extracted_upis,
                    "injection_flags": wrapper.injection_flags,
                },
            )
            refs.append(
                LedgerRef(
                    seq_id=ocr_entry.seq_id,
                    entry_hash=ocr_entry.entry_hash,
                    tool_name="image_ocr",
                    timestamp_utc=now_utc,
                )
            )
            ocr_results.append(
                {
                    "artifact_id": art.artifact_id,
                    "filename": art.filename,
                    "engine": ocr_out.engine,
                    "provider_mode": ocr_out.provider_mode.value,
                    "text_sha256": wrapper.raw_sha256,
                    "sanitized_text": wrapper.sanitized_text,
                    "extracted_utrs": ocr_out.extracted_utrs,
                    "extracted_upis": ocr_out.extracted_upis,
                    "extracted_phones": ocr_out.extracted_phones,
                    "extracted_urls": ocr_out.extracted_urls,
                    "injection_flags": wrapper.injection_flags,
                    "tool_call_id": ocr_tc,
                }
            )
            new_iocs.extend(ocr_out.extracted_iocs)
        except Exception as exc:
            gaps.append(
                DataGapItem(
                    source=f"image_ocr:{art.filename}",
                    reason=str(exc),
                    impact="medium",
                    remediation_hint="Install tesseract-ocr locally or configure a Vision-capable LLM.",
                )
            )

    # 3b. PDF FIR / complaint / bank-statement extraction (P1-3) + Firewall.
    for art in state.get("artifacts", []):
        if art.artifact_type != "pdf":
            continue
        pdf_tc = f"tc_pdf_{uuid.uuid4().hex[:8]}"
        try:
            from adhiksha.security.pdf_extractor import extract_text_from_pdf

            blob_path = vault.resolve_safe(art.vault_relpath)
            pdf_out = extract_text_from_pdf(
                blob_path.read_bytes(),
                artifact_id=art.artifact_id,
                source_tool_call_id=pdf_tc,
                execution_mode=exec_mode,
                ocr_backend=settings.ocr_backend,
            )
            wrapper = pdf_out.untrusted_wrapper
            wrappers.append(wrapper)
            if wrapper.injection_flags:
                event_bus.publish(
                    case_id=case_id,
                    event_type="security.injection_detected",
                    agent="intake_agent",
                    payload={
                        "source_id": wrapper.source_id,
                        "flags": wrapper.injection_flags,
                        "sanitized_sha256": sha256_text(wrapper.sanitized_text),
                    },
                )
            if pdf_out.is_scanned_pdf and pdf_out.engine == "pypdf":
                gaps.append(
                    DataGapItem(
                        source=f"pdf_extractor:{art.filename}",
                        reason="PDF contains little or no embedded text (likely scanned image PDF).",
                        impact="medium",
                        remediation_hint="Install rapidocr-onnxruntime + pypdfium2 or Tesseract/Vision LLM to OCR scanned pages.",
                    )
                )
            pdf_entry = ledger.append(
                case_id=case_id,
                event_type=LedgerEventType.OCR_EXTRACT,
                actor_type=ActorType.AGENT,
                actor_id="intake_agent",
                tool_call_id=pdf_tc,
                input_sha256=art.sha256,
                output_sha256=wrapper.raw_sha256,
                artifact_sha256=art.sha256,
                metadata={
                    "engine": pdf_out.engine,
                    "provider_mode": pdf_out.provider_mode.value,
                    "page_count": pdf_out.page_count,
                    "pages_parsed": pdf_out.pages_parsed,
                    "is_scanned_pdf": pdf_out.is_scanned_pdf,
                    "extracted_utrs": pdf_out.extracted_utrs,
                    "extracted_upis": pdf_out.extracted_upis,
                    "extracted_ifscs": pdf_out.extracted_ifscs,
                    "injection_flags": wrapper.injection_flags,
                },
            )
            refs.append(
                LedgerRef(
                    seq_id=pdf_entry.seq_id,
                    entry_hash=pdf_entry.entry_hash,
                    tool_name="pdf_extractor",
                    timestamp_utc=now_utc,
                )
            )
            ocr_results.append(
                {
                    "artifact_id": art.artifact_id,
                    "filename": art.filename,
                    "engine": pdf_out.engine,
                    "provider_mode": pdf_out.provider_mode.value,
                    "text_sha256": wrapper.raw_sha256,
                    "sanitized_text": wrapper.sanitized_text,
                    "extracted_utrs": pdf_out.extracted_utrs,
                    "extracted_upis": pdf_out.extracted_upis,
                    "extracted_phones": pdf_out.extracted_phones,
                    "extracted_urls": pdf_out.extracted_urls,
                    "extracted_ifscs": pdf_out.extracted_ifscs,
                    "injection_flags": wrapper.injection_flags,
                    "tool_call_id": pdf_tc,
                }
            )
            new_iocs.extend(pdf_out.extracted_iocs)
        except Exception as exc:
            gaps.append(
                DataGapItem(
                    source=f"pdf_extractor:{art.filename}",
                    reason=str(exc),
                    impact="medium",
                    remediation_hint="Verify uploaded file is a valid, unencrypted PDF document.",
                )
            )

    # 4. Classify CrimeCategory via tool-free LLM router using wrapped untrusted XML.
    artifact_hints = ", ".join(f"{a.artifact_type}:{a.filename}" for a in state.get("artifacts", []))
    user_context = (
        f"Artifacts: {artifact_hints or 'none'}\n"
        f"Seed URL: {state.get('seed_url') or 'none'}\n"
        f"IOC count: {len(new_iocs)}\n"
        f"{complaint_wrapper.wrapped_xml}"
    )
    try:
        llm = build_llm(settings, role="intake")
        cls_out = await asyncio.to_thread(
            invoke_structured_safe,
            llm,
            system_prompt=INTAKE_SYSTEM_PROMPT,
            user_prompt=user_context,
            schema_cls=_IntakeClassificationOutput,
            schema_name="intake_classification",
            require_untrusted_delimiter=True,
        )
        category = _safe_crime_category(cls_out.crime_category)
        conf = _safe_confidence(cls_out.confidence)
    except Exception as exc:
        category = CrimeCategory.UNKNOWN
        conf = ConfidenceLevel.UNVERIFIED
        gaps.append(
            DataGapItem(
                source="intake_agent.llm_classifier",
                reason=f"Live LLM classification unavailable ({type(exc).__name__}: {str(exc)[:200]})",
                impact="medium",
                remediation_hint="Verify LLM_PROVIDER endpoint connectivity/quota; deterministic IOC intake succeeded.",
            )
        )

    entry = ledger.append(
        case_id=case_id,
        event_type=LedgerEventType.INTAKE,
        actor_type=ActorType.AGENT,
        actor_id="intake_agent",
        tool_call_id=intake_tc,
        input_sha256=sha256_text(complaint_text or case_id),
        output_sha256=sha256_json({"category": category.value, "ioc_count": len(new_iocs)}),
        metadata={"crime_category": category.value, "confidence": conf.value, "ioc_count": len(new_iocs)},
    )
    refs.append(
        LedgerRef(
            seq_id=entry.seq_id,
            entry_hash=entry.entry_hash,
            tool_name="intake_agent",
            timestamp_utc=now_utc,
        )
    )

    for ioc in new_iocs[:30]:
        event_bus.publish(
            case_id=case_id,
            event_type="ioc.discovered",
            agent="intake_agent",
            payload={
                "ioc_id": ioc.ioc_id,
                "ioc_type": ioc.ioc_type.value,
                "display_value": ioc.display_value,
                "provider_mode": ioc.provider_mode.value,
            },
            ledger_entry_hash=entry.entry_hash,
        )

    event_bus.publish(
        case_id=case_id,
        event_type="agent.thought_summary",
        agent="intake_agent",
        payload={
            "summary": f"Classified MO as {category.value} ({conf.value}); extracted {len(new_iocs)} validated IOCs and {len(ocr_results)} OCR record(s)."
        },
        ledger_entry_hash=entry.entry_hash,
    )
    event_bus.publish(case_id=case_id, event_type="agent.completed", agent="intake_agent")

    return {
        "crime_category": category,
        "crime_confidence": conf,
        "iocs": new_iocs,
        "untrusted_wrappers": wrappers,
        "image_ocr_results": ocr_results,
        "data_gaps": gaps,
        "ledger_refs": refs,
        "step_count": state.get("step_count", 0) + 1,
    }
