"""PDF FIR, complaint & bank-statement text/IOC extractor with offline RapidOCR fallback and firewall wrapping."""

from __future__ import annotations

import io
import re
import shutil
import subprocess
import tempfile
import threading
import warnings as py_warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from PIL import Image, UnidentifiedImageError

from adhiksha.schemas.artifacts import IOCRecord, UntrustedTextWrapper
from adhiksha.schemas.enums import ConfidenceLevel, ExecutionMode, IOCType, ProviderMode
from adhiksha.security.firewall import sanitize_untrusted_text
from adhiksha.security.ioc_validator import extract_iocs_from_text

DEFAULT_MAX_PDF_PAGES = 100
DEFAULT_MAX_PDF_CHARS = 250_000
DEFAULT_MAX_OCR_PAGES = 15
SCANNED_PAGE_MIN_NON_WS_CHARS = 30
_MAX_OCR_IMAGE_PIXELS = 40_000_000
_PDF_MAGIC = b"%PDF-"
_IFSC_RE = re.compile(r"\b([A-Z]{4}0[A-Z0-9]{6})\b")
_UTR_RE = re.compile(r"\b([0-9]{12})\b")
_UPI_RE = re.compile(r"\b([a-zA-Z0-9.\-_]{2,64}@[a-zA-Z]{2,32})\b")
_PHONE_RE = re.compile(r"(?:\+91[\-\s]?|0)?([6-9][0-9]{9})\b")
_URL_RE = re.compile(r"https?://[^\s\"'<>]{4,500}", re.IGNORECASE)

_RAPIDOCR_LOCK = threading.Lock()
_RAPIDOCR_INSTANCE: Any | None = None


@dataclass
class PDFExtractionResult:
    """Structured output from safe PDF text extraction & firewall sanitization."""

    artifact_id: str
    page_count: int
    pages_parsed: int
    engine: str
    provider_mode: ProviderMode
    is_scanned_pdf: bool
    untrusted_wrapper: UntrustedTextWrapper
    extracted_iocs: list[IOCRecord] = field(default_factory=list)
    extracted_utrs: list[str] = field(default_factory=list)
    extracted_upis: list[str] = field(default_factory=list)
    extracted_ifscs: list[str] = field(default_factory=list)
    extracted_phones: list[str] = field(default_factory=list)
    extracted_urls: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _get_rapidocr_engine() -> Any | None:
    """Lazily initialize and cache a shared offline RapidOCR engine instance."""
    global _RAPIDOCR_INSTANCE
    if _RAPIDOCR_INSTANCE is not None:
        return _RAPIDOCR_INSTANCE
    with _RAPIDOCR_LOCK:
        if _RAPIDOCR_INSTANCE is not None:
            return _RAPIDOCR_INSTANCE
        try:
            from rapidocr_onnxruntime import RapidOCR
        except ImportError:
            return None
        _RAPIDOCR_INSTANCE = RapidOCR()
        return _RAPIDOCR_INSTANCE


def _run_rapidocr_on_pil_image(engine: Any, img: Image.Image) -> str:
    """Run RapidOCR on a Pillow RGB image and join detected lines."""
    rgb = img.convert("RGB")
    if rgb.width * rgb.height > _MAX_OCR_IMAGE_PIXELS:
        raise ValueError(f"Embedded PDF image exceeds pixel limit {_MAX_OCR_IMAGE_PIXELS}")
    import numpy as np

    result, _elapsed = engine(np.asarray(rgb))
    if not result:
        return ""
    lines = [
        str(entry[1]).strip()
        for entry in result
        if isinstance(entry, (list, tuple)) and len(entry) >= 2 and str(entry[1]).strip()
    ]
    return "\n".join(lines).strip()


def _ocr_pages_with_rapidocr(
    pdf_bytes: bytes,
    page_indices: list[int],
    *,
    max_ocr_pages: int = DEFAULT_MAX_OCR_PAGES,
) -> tuple[dict[int, str], list[str], str]:
    """Run offline RapidOCR on scanned PDF pages (pypdfium2 preferred, pypdf page.images fallback)."""
    ocr_engine = _get_rapidocr_engine()
    if ocr_engine is None:
        return {}, ["scanned_pdf_rapidocr_unavailable"], "unavailable"

    target_indices = page_indices[:max_ocr_pages]
    warnings: list[str] = []
    if len(page_indices) > max_ocr_pages:
        warnings.append(f"scanned_pdf_ocr_page_cap_applied:{max_ocr_pages}/{len(page_indices)}")

    page_texts: dict[int, str] = {}
    used_backend = "none"

    # Preferred path: pypdfium2 full-page rasterization.
    pdfium_mod: Any | None = None
    try:
        import pypdfium2 as pdfium

        pdfium_mod = pdfium
    except ImportError:
        pdfium_mod = None

    if pdfium_mod is not None:
        pdf_doc: Any | None = None
        try:
            pdf_doc = pdfium_mod.PdfDocument(pdf_bytes)
            used_backend = "pypdfium2"
            for idx in target_indices:
                if idx >= len(pdf_doc):
                    continue
                page = None
                bitmap = None
                try:
                    page = pdf_doc[idx]
                    bitmap = page.render(scale=2.5)
                    pil_img = bitmap.to_pil()
                    text = _run_rapidocr_on_pil_image(ocr_engine, pil_img)
                    if text:
                        page_texts[idx + 1] = text
                except Exception as exc:
                    warnings.append(
                        f"scanned_pdf_pypdfium2_page_failed:{idx + 1}:{type(exc).__name__}"
                    )
                finally:
                    if bitmap is not None and hasattr(bitmap, "close"):
                        bitmap.close()
                    if page is not None and hasattr(page, "close"):
                        page.close()
            return page_texts, warnings, used_backend
        except Exception as exc:
            warnings.append(f"scanned_pdf_pypdfium2_failed:{type(exc).__name__}")
        finally:
            if pdf_doc is not None and hasattr(pdf_doc, "close"):
                pdf_doc.close()

    # Fallback path: extract embedded page images via pypdf page.images -> Pillow -> RapidOCR.
    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(pdf_bytes))
    used_backend = "pypdf_images"
    for idx in target_indices:
        if idx >= len(reader.pages):
            continue
        page_lines: list[str] = []
        try:
            images = list(reader.pages[idx].images)
        except Exception as exc:
            warnings.append(f"scanned_pdf_image_extract_failed:{idx + 1}:{type(exc).__name__}")
            continue
        for img_idx, img_file in enumerate(images):
            try:
                raw_data = img_file.data
                if not raw_data:
                    continue
                with py_warnings.catch_warnings():
                    py_warnings.simplefilter("error", Image.DecompressionBombWarning)
                    with Image.open(io.BytesIO(raw_data)) as img:
                        img.load()
                        text = _run_rapidocr_on_pil_image(ocr_engine, img)
                if text:
                    page_lines.append(text)
            except (
                UnidentifiedImageError,
                Image.DecompressionBombError,
                Image.DecompressionBombWarning,
                ValueError,
                OSError,
            ) as exc:
                warnings.append(
                    f"scanned_pdf_embedded_image_failed:{idx + 1}:{img_idx}:{type(exc).__name__}"
                )
            except Exception as exc:
                warnings.append(
                    f"scanned_pdf_rapidocr_image_failed:{idx + 1}:{img_idx}:{type(exc).__name__}"
                )
        if page_lines:
            page_texts[idx + 1] = "\n".join(page_lines).strip()

    return page_texts, warnings, used_backend


def _ocr_scanned_pdf(
    pdf_bytes: bytes,
    *,
    max_ocr_pages: int = DEFAULT_MAX_OCR_PAGES,
) -> tuple[str, list[str]]:
    """Best-effort rasterization of image-only PDFs via pdftoppm + tesseract (no shell=True)."""
    pdftoppm = shutil.which("pdftoppm")
    tesseract = shutil.which("tesseract")
    if not pdftoppm or not tesseract:
        return "", ["scanned_pdf_detected_ocr_tools_unavailable"]

    texts: list[str] = []
    warnings: list[str] = []
    with tempfile.TemporaryDirectory(prefix="adhiksha_pdf_ocr_") as tmp:
        tmp_dir = Path(tmp)
        pdf_path = tmp_dir / "input.pdf"
        pdf_path.write_bytes(pdf_bytes)
        prefix = tmp_dir / "page"
        try:
            subprocess.run(  # noqa: S603
                [
                    pdftoppm,
                    "-png",
                    "-r",
                    "200",
                    "-f",
                    "1",
                    "-l",
                    str(max_ocr_pages),
                    str(pdf_path),
                    str(prefix),
                ],
                check=True,
                timeout=30,
                capture_output=True,
            )
        except (subprocess.SubprocessError, OSError) as exc:
            return "", [f"scanned_pdf_rasterize_failed:{type(exc).__name__}"]

        for img_path in sorted(tmp_dir.glob("page-*.png")):
            try:
                proc = subprocess.run(  # noqa: S603
                    [tesseract, str(img_path), "stdout", "--psm", "6"],
                    check=True,
                    timeout=20,
                    capture_output=True,
                    text=True,
                )
                if proc.stdout.strip():
                    texts.append(proc.stdout.strip())
            except (subprocess.SubprocessError, OSError) as exc:
                warnings.append(
                    f"scanned_pdf_tesseract_page_failed:{img_path.name}:{type(exc).__name__}"
                )
    return "\n\n".join(texts).strip(), warnings


def extract_text_from_pdf(
    pdf_bytes: bytes,
    *,
    artifact_id: str,
    source_tool_call_id: str,
    execution_mode: ExecutionMode,
    max_pages: int = DEFAULT_MAX_PDF_PAGES,
    max_chars: int = DEFAULT_MAX_PDF_CHARS,
    max_ocr_pages: int = DEFAULT_MAX_OCR_PAGES,
    ocr_backend: str = "auto",
) -> PDFExtractionResult:
    """Parse PDF bytes via pypdf (+ offline RapidOCR and pdftoppm/tesseract fallbacks), neutralize prompt injections, and extract IOCs."""
    if not pdf_bytes.startswith(_PDF_MAGIC):
        raise ValueError("Invalid PDF header: missing %PDF- magic bytes.")

    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(pdf_bytes))
    total_pages = len(reader.pages)
    pages_to_read = min(total_pages, max_pages)
    page_text_map: dict[int, str] = {}
    scanned_page_indices: list[int] = []
    warnings: list[str] = []
    engine = "pypdf"

    for idx in range(pages_to_read):
        page_text = reader.pages[idx].extract_text() or ""
        non_ws_len = len("".join(page_text.split()))
        if non_ws_len < SCANNED_PAGE_MIN_NON_WS_CHARS:
            scanned_page_indices.append(idx)
        if page_text.strip():
            page_text_map[idx + 1] = page_text.strip()

    if total_pages > max_pages:
        warnings.append(f"pdf_page_cap_applied:{pages_to_read}/{total_pages}")

    is_scanned = total_pages == 0 or bool(scanned_page_indices)
    rapidocr_page_texts: dict[int, str] = {}
    tesseract_ocr_text = ""

    if scanned_page_indices and ocr_backend != "disabled":
        rapidocr_page_texts, rapid_warnings, raster_backend = _ocr_pages_with_rapidocr(
            pdf_bytes,
            scanned_page_indices,
            max_ocr_pages=max_ocr_pages,
        )
        warnings.extend(rapid_warnings)
        if rapidocr_page_texts:
            engine = f"pypdf+rapidocr({raster_backend})"
            warnings.append("scanned_pdf_ocr_applied")
            warnings.append("scanned_pdf_rapidocr_applied")
        elif not page_text_map:
            tesseract_ocr_text, ocr_warnings = _ocr_scanned_pdf(pdf_bytes)
            warnings.extend(ocr_warnings)
            if tesseract_ocr_text:
                engine = "pypdf+pdftoppm+tesseract"
                warnings.append("scanned_pdf_ocr_applied")
            else:
                warnings.append("scanned_pdf_detected_ocr_recommended")
    elif total_pages == 0:
        warnings.append("scanned_pdf_detected_ocr_recommended")

    # Assemble combined raw text in page order while respecting max_chars cap.
    chunks: list[str] = []
    char_count = 0
    for idx in range(pages_to_read):
        page_num = idx + 1
        snippet = rapidocr_page_texts.get(page_num) or page_text_map.get(page_num) or ""
        if not snippet:
            continue
        remaining = max_chars - char_count
        if remaining <= 0:
            warnings.append(f"pdf_char_cap_reached:{max_chars}")
            break
        capped = snippet[:remaining]
        chunks.append(capped)
        char_count += len(capped)

    if tesseract_ocr_text and not chunks:
        chunks.append(tesseract_ocr_text[:max_chars])

    raw_text = "\n\n".join(chunks).strip()
    wrapper = sanitize_untrusted_text(
        raw_text,
        source_id=f"pdf:{artifact_id}",
        tool_call_id=source_tool_call_id,
    )
    sanitized = wrapper.sanitized_text
    pmode = ProviderMode.DEMO_FIXTURE if execution_mode == ExecutionMode.DEMO else ProviderMode.LIVE

    extracted_iocs: list[IOCRecord] = []
    seen_ioc_ids: set[str] = set()

    def _merge_iocs(items: list[IOCRecord]) -> None:
        for item in items:
            if item.ioc_id not in seen_ioc_ids:
                seen_ioc_ids.add(item.ioc_id)
                extracted_iocs.append(item)

    # Extract per-page IOCs from RapidOCR pages with explicit pdf_page_{n} + pdf_rapidocr provenance.
    for page_num in sorted(rapidocr_page_texts):
        page_wrapper = sanitize_untrusted_text(
            rapidocr_page_texts[page_num],
            source_id=f"pdf:{artifact_id}:page_{page_num}",
            tool_call_id=source_tool_call_id,
        )
        page_iocs = extract_iocs_from_text(
            page_wrapper.sanitized_text,
            source_tool_call_id=source_tool_call_id,
            discovered_by_agent="intake_agent",
            execution_mode=execution_mode,
            provider_mode=pmode,
            confidence=ConfidenceLevel.HIGH,
            source_artifact_id=artifact_id,
            metadata={
                "source_artifact": f"pdf_page_{page_num}",
                "extraction_method": "pdf_rapidocr",
            },
        )
        _merge_iocs(page_iocs)
        # Preserve any injection flags raised on individual OCR pages.
        for flag in page_wrapper.injection_flags:
            if flag not in wrapper.injection_flags:
                wrapper.injection_flags.append(flag)

    # Also extract IOCs from the full sanitized PDF text (embedded text pages or tesseract fallback).
    _merge_iocs(
        extract_iocs_from_text(
            sanitized,
            source_tool_call_id=source_tool_call_id,
            discovered_by_agent="intake_agent",
            execution_mode=execution_mode,
            provider_mode=pmode,
            confidence=ConfidenceLevel.HIGH,
            source_artifact_id=artifact_id,
        )
    )

    utrs = sorted(
        {i.display_value for i in extracted_iocs if i.ioc_type == IOCType.UTR_NUMBER}
        | set(_UTR_RE.findall(sanitized))
    )
    upis = sorted(
        {i.display_value for i in extracted_iocs if i.ioc_type == IOCType.UPI_ID}
        | set(_UPI_RE.findall(sanitized))
    )
    ifscs = sorted(set(_IFSC_RE.findall(sanitized)))
    phones = sorted(
        {i.display_value for i in extracted_iocs if i.ioc_type == IOCType.PHONE}
        | {f"+91{p}" for p in _PHONE_RE.findall(sanitized)}
    )
    urls = sorted(
        {i.display_value for i in extracted_iocs if i.ioc_type == IOCType.URL}
        | set(_URL_RE.findall(sanitized))
    )

    return PDFExtractionResult(
        artifact_id=artifact_id,
        page_count=total_pages,
        pages_parsed=pages_to_read,
        engine=engine,
        provider_mode=pmode,
        is_scanned_pdf=is_scanned,
        untrusted_wrapper=wrapper,
        extracted_iocs=extracted_iocs,
        extracted_utrs=utrs,
        extracted_upis=upis,
        extracted_ifscs=ifscs,
        extracted_phones=phones,
        extracted_urls=urls,
        warnings=warnings,
    )
