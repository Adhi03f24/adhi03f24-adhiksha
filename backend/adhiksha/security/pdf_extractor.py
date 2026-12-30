"""PDF FIR, complaint & bank-statement text/IOC extractor with resource caps and firewall wrapping."""

from __future__ import annotations

import io
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from adhiksha.schemas.artifacts import IOCRecord, UntrustedTextWrapper
from adhiksha.schemas.enums import ConfidenceLevel, ExecutionMode, IOCType, ProviderMode
from adhiksha.security.firewall import sanitize_untrusted_text
from adhiksha.security.ioc_validator import extract_iocs_from_text

DEFAULT_MAX_PDF_PAGES = 100
DEFAULT_MAX_PDF_CHARS = 250_000
_PDF_MAGIC = b"%PDF-"
_IFSC_RE = re.compile(r"\b([A-Z]{4}0[A-Z0-9]{6})\b")
_UTR_RE = re.compile(r"\b([0-9]{12})\b")
_UPI_RE = re.compile(r"\b([a-zA-Z0-9.\-_]{2,64}@[a-zA-Z]{2,32})\b")
_PHONE_RE = re.compile(r"(?:\+91[\-\s]?|0)?([6-9][0-9]{9})\b")
_URL_RE = re.compile(r"https?://[^\s\"'<>]{4,500}", re.IGNORECASE)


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


def _ocr_scanned_pdf(
    pdf_bytes: bytes,
    *,
    max_ocr_pages: int = 10,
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
                [pdftoppm, "-png", "-r", "200", "-f", "1", "-l", str(max_ocr_pages), str(pdf_path), str(prefix)],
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
                warnings.append(f"scanned_pdf_tesseract_page_failed:{img_path.name}:{type(exc).__name__}")
    return "\n\n".join(texts).strip(), warnings


def extract_text_from_pdf(
    pdf_bytes: bytes,
    *,
    artifact_id: str,
    source_tool_call_id: str,
    execution_mode: ExecutionMode,
    max_pages: int = DEFAULT_MAX_PDF_PAGES,
    max_chars: int = DEFAULT_MAX_PDF_CHARS,
) -> PDFExtractionResult:
    """Parse PDF bytes safely using pypdf (+ scanned-PDF pdftoppm/tesseract OCR fallback), neutralize prompt injections, and extract IOCs."""
    if not pdf_bytes.startswith(_PDF_MAGIC):
        raise ValueError("Invalid PDF header: missing %PDF- magic bytes.")

    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(pdf_bytes))
    total_pages = len(reader.pages)
    pages_to_read = min(total_pages, max_pages)
    chunks: list[str] = []
    warnings: list[str] = []
    char_count = 0
    engine = "pypdf"

    for idx in range(pages_to_read):
        page_text = reader.pages[idx].extract_text() or ""
        if not page_text.strip():
            continue
        remaining = max_chars - char_count
        if remaining <= 0:
            warnings.append(f"pdf_char_cap_reached:{max_chars}")
            break
        snippet = page_text[:remaining]
        chunks.append(snippet)
        char_count += len(snippet)

    if total_pages > max_pages:
        warnings.append(f"pdf_page_cap_applied:{pages_to_read}/{total_pages}")

    raw_text = "\n\n".join(chunks).strip()
    is_scanned = len(raw_text) < 20
    if is_scanned:
        ocr_text, ocr_warnings = _ocr_scanned_pdf(pdf_bytes)
        warnings.extend(ocr_warnings)
        if ocr_text:
            raw_text = ocr_text[:max_chars]
            engine = "pypdf+pdftoppm+tesseract"
            warnings.append("scanned_pdf_ocr_applied")
        else:
            warnings.append("scanned_pdf_detected_ocr_recommended")

    wrapper = sanitize_untrusted_text(
        raw_text,
        source_id=f"pdf:{artifact_id}",
        tool_call_id=source_tool_call_id,
    )
    sanitized = wrapper.sanitized_text
    pmode = ProviderMode.DEMO_FIXTURE if execution_mode == ExecutionMode.DEMO else ProviderMode.LIVE

    extracted_iocs = extract_iocs_from_text(
        sanitized,
        source_tool_call_id=source_tool_call_id,
        discovered_by_agent="intake_agent",
        execution_mode=execution_mode,
        provider_mode=pmode,
        confidence=ConfidenceLevel.HIGH,
        source_artifact_id=artifact_id,
    )
    utrs = sorted({i.display_value for i in extracted_iocs if i.ioc_type == IOCType.UTR_NUMBER} | set(_UTR_RE.findall(sanitized)))
    upis = sorted({i.display_value for i in extracted_iocs if i.ioc_type == IOCType.UPI_ID} | set(_UPI_RE.findall(sanitized)))
    ifscs = sorted(set(_IFSC_RE.findall(sanitized)))
    phones = sorted({i.display_value for i in extracted_iocs if i.ioc_type == IOCType.PHONE} | {f"+91{p}" for p in _PHONE_RE.findall(sanitized)})
    urls = sorted({i.display_value for i in extracted_iocs if i.ioc_type == IOCType.URL} | set(_URL_RE.findall(sanitized)))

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
