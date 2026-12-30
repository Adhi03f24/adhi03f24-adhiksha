"""Static ELF (.so) analyzer powered by pyelftools with optional Ghidra stub hook."""

from __future__ import annotations

import hashlib
import io
import re
import zipfile
from pathlib import Path
from typing import Any

from elftools.common.exceptions import ELFError
from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

from adhiksha.security.archive_guard import (
    DEFAULT_MAX_ENTRY_BYTES,
    ArchiveSecurityError,
    inspect_zip_archive,
    safe_read_zip_member,
)
from adhiksha.security.secret_redactor import redact_secrets
from mcp_servers.mcp_apk_re.ghidra_stub import GhidraDecompilerAdapter, NativeBinaryAnalyzer

_PRINTABLE_ASCII_RE = re.compile(rb"[\x20-\x7e]{5,256}")
_INTERESTING_STRING_RE = re.compile(
    r"(?i)(https?://|java_|jni_|telegram|firebase|socket|connect|exec|system|popen|"
    r"dlopen|ptrace|openssl|aes|rsa|dex|hook|frida|xposed|/data/|/system/|/proc/|"
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b)"
)
_MAX_EXPORTED_SYMBOLS = 200
_MAX_INTERESTING_STRINGS = 100
_MAX_STRING_SCAN_BYTES = 4 * 1024 * 1024
_EXPORT_BINDINGS = frozenset({"STB_GLOBAL", "STB_WEAK"})
_EXPORT_TYPES = frozenset({"STT_FUNC", "STT_OBJECT", "STT_NOTYPE"})


def _extract_interesting_strings(elf: ELFFile, fallback_bytes: bytes) -> list[str]:
    buffers: list[bytes] = []
    for section_name in (".rodata", ".dynstr", ".data"):
        section = elf.get_section_by_name(section_name)
        if section is not None:
            try:
                buffers.append(section.data()[:_MAX_STRING_SCAN_BYTES])
            except (ELFError, OSError, ValueError):
                continue

    if not buffers:
        buffers.append(fallback_bytes[:_MAX_STRING_SCAN_BYTES])

    interesting: list[str] = []
    seen: set[str] = set()
    for buf in buffers:
        for match in _PRINTABLE_ASCII_RE.finditer(buf):
            text = match.group(0).decode("ascii", errors="ignore").strip()
            if not text or not _INTERESTING_STRING_RE.search(text):
                continue
            redacted, _ = redact_secrets(text)
            if redacted not in seen:
                seen.add(redacted)
                interesting.append(redacted)
                if len(interesting) >= _MAX_INTERESTING_STRINGS:
                    return interesting
    return interesting


def parse_elf_bytes(
    elf_bytes: bytes,
    *,
    library_name: str,
    use_ghidra_stub: bool = False,
    ghidra_analyzer: NativeBinaryAnalyzer | None = None,
) -> tuple[dict[str, Any], list[str]]:
    """Parse a single ELF shared-library byte buffer using pyelftools."""
    warnings: list[str] = []
    digest = hashlib.sha256(elf_bytes).hexdigest()
    arch = "unknown"
    dt_needed: list[str] = []
    exported_symbols: list[str] = []
    interesting_strings: list[str] = []

    try:
        elf = ELFFile(io.BytesIO(elf_bytes))
        arch = str(elf.get_machine_arch())

        seen_needed: set[str] = set()
        seen_symbols: set[str] = set()
        for section in elf.iter_sections():
            if isinstance(section, DynamicSection):
                for tag in section.iter_tags():
                    if tag.entry.d_tag == "DT_NEEDED":
                        lib_name = str(getattr(tag, "needed", ""))
                        if lib_name and lib_name not in seen_needed:
                            seen_needed.add(lib_name)
                            dt_needed.append(lib_name)
            elif isinstance(section, SymbolTableSection):
                if section.name not in {".dynsym", ".symtab"}:
                    continue
                for sym in section.iter_symbols():
                    if len(exported_symbols) >= _MAX_EXPORTED_SYMBOLS:
                        break
                    name = sym.name
                    if not name or name in seen_symbols:
                        continue
                    shndx = sym["st_shndx"]
                    if shndx == "SHN_UNDEF":
                        continue
                    info = sym["st_info"]
                    if info["bind"] in _EXPORT_BINDINGS and info["type"] in _EXPORT_TYPES:
                        seen_symbols.add(name)
                        exported_symbols.append(str(name))

        interesting_strings = _extract_interesting_strings(elf, elf_bytes)
    except (ELFError, OSError, ValueError) as exc:
        arch = "invalid_elf"
        warnings.append(f"elf_parse_failed:{library_name}:{exc}")

    ghidra_status = "stub_unavailable"
    ghidra_details: dict[str, Any] | None = None
    if use_ghidra_stub:
        adapter = ghidra_analyzer if ghidra_analyzer is not None else GhidraDecompilerAdapter()
        ghidra_details = adapter.analyze(elf_bytes, library_name=library_name, arch=arch)
        raw_status = str(ghidra_details.get("ghidra_analysis", "stub_unavailable"))
        ghidra_status = raw_status if raw_status in {"stub_unavailable", "report"} else "stub_unavailable"

    entry: dict[str, Any] = {
        "name": library_name,
        "arch": arch,
        "size_bytes": len(elf_bytes),
        "sha256": digest,
        "dt_needed": dt_needed,
        "exported_symbols": exported_symbols,
        "interesting_strings": interesting_strings,
        "ghidra_analysis": ghidra_status,
    }
    if ghidra_details is not None:
        entry["ghidra_details"] = ghidra_details
    return entry, warnings


def inspect_native_libraries(
    archive_path: Path,
    *,
    use_ghidra_stub: bool = False,
    ghidra_analyzer: NativeBinaryAnalyzer | None = None,
    max_entry_bytes: int = DEFAULT_MAX_ENTRY_BYTES,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Inspect all .so shared libraries contained inside a guarded ZIP/APK archive."""
    inspection = inspect_zip_archive(archive_path)
    so_entries = [name for name in inspection.entry_names if name.lower().endswith(".so")]
    libraries: list[dict[str, Any]] = []
    warnings: list[str] = list(inspection.warnings)

    if not so_entries:
        return libraries, warnings

    with zipfile.ZipFile(archive_path, mode="r") as zf:
        for entry_name in so_entries:
            try:
                elf_bytes = safe_read_zip_member(zf, entry_name, max_entry_bytes=max_entry_bytes)
            except ArchiveSecurityError as exc:
                warnings.append(f"native_lib_skipped:{entry_name}:{exc.error_code}")
                continue
            parsed, entry_warnings = parse_elf_bytes(
                elf_bytes,
                library_name=entry_name,
                use_ghidra_stub=use_ghidra_stub,
                ghidra_analyzer=ghidra_analyzer,
            )
            libraries.append(parsed)
            warnings.extend(entry_warnings)

    return libraries, warnings
