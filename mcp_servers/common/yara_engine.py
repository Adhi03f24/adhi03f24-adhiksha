"""YARA compilation cache, bounded/ZIP-decompressing scanning, redaction, and structural fingerprinting."""

from __future__ import annotations

import hashlib
import zipfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import yara

from adhiksha.security.archive_guard import inspect_zip_archive, safe_read_zip_member
from adhiksha.security.secret_redactor import redact_secrets

DEFAULT_RULES_DIR = Path(__file__).resolve().parent / "yara_rules"
DEFAULT_EXTRA_RULES_DIRS: tuple[Path, ...] = (
    Path(__file__).resolve().parents[1] / "mcp_apk_re" / "rules",
)
_MAX_MATCH_STRING_CHARS = 120
_MAX_MATCHED_STRINGS_PER_RULE = 20

_RULES_CACHE: dict[tuple[tuple[str, ...], tuple[tuple[str, int], ...]], Any] = {}


def list_rule_files(rules_dir: Path | None = None) -> list[Path]:
    """Return sorted .yar/.yara rule files from explicit rules_dir or default rule directories."""
    if rules_dir is not None:
        target_dir = Path(rules_dir).resolve()
        if not target_dir.is_dir():
            raise FileNotFoundError(f"YARA rules directory not found: {target_dir}")
        files = sorted(
            p for p in target_dir.iterdir() if p.is_file() and p.suffix.lower() in {".yar", ".yara"}
        )
        if not files:
            raise FileNotFoundError(f"No .yar/.yara rule files found in: {target_dir}")
        return files

    candidate_dirs = [DEFAULT_RULES_DIR, *DEFAULT_EXTRA_RULES_DIRS]
    files = []
    for d in candidate_dirs:
        resolved = d.resolve()
        if resolved.is_dir():
            files.extend(
                sorted(
                    p for p in resolved.iterdir() if p.is_file() and p.suffix.lower() in {".yar", ".yara"}
                )
            )
    if not files:
        raise FileNotFoundError(
            f"No .yar/.yara rule files found in: {[str(d) for d in candidate_dirs]}"
        )
    return files


def compile_rules(rules_dir: Path | None = None) -> Any:
    """Compile and cache all .yar/.yara files keyed by (dirs, paths, mtimes)."""
    rule_files = list_rule_files(rules_dir)
    dir_key = tuple(sorted({str(p.parent) for p in rule_files}))
    cache_key = (dir_key, tuple((str(p), p.stat().st_mtime_ns) for p in rule_files))
    cached = _RULES_CACHE.get(cache_key)
    if cached is not None:
        return cached

    filepaths: dict[str, str] = {}
    for p in rule_files:
        namespace = p.stem
        if namespace in filepaths:
            namespace = f"{p.parent.name}_{p.stem}"
        filepaths[namespace] = str(p)
    compiled = yara.compile(filepaths=filepaths)
    _RULES_CACHE[cache_key] = compiled
    return compiled


def _redact_match_strings(raw_strings: Sequence[Any]) -> list[str]:
    cleaned: list[str] = []
    seen: set[str] = set()
    for string_match in raw_strings:
        instances = getattr(string_match, "instances", ())
        for inst in instances:
            raw_data = getattr(inst, "matched_data", b"")
            if isinstance(raw_data, bytes):
                decoded = raw_data.decode("utf-8", errors="replace")
            else:
                decoded = str(raw_data)
            redacted, _ = redact_secrets(decoded)
            capped = redacted[:_MAX_MATCH_STRING_CHARS]
            if capped and capped not in seen:
                seen.add(capped)
                cleaned.append(capped)
                if len(cleaned) >= _MAX_MATCHED_STRINGS_PER_RULE:
                    return cleaned
    return cleaned


def _format_matches(raw_matches: Sequence[Any]) -> list[dict[str, Any]]:
    formatted: list[dict[str, Any]] = []
    for match in raw_matches:
        formatted.append(
            {
                "rule": str(match.rule),
                "namespace": str(match.namespace),
                "tags": [str(t) for t in match.tags],
                "matched_strings_redacted": _redact_match_strings(match.strings),
            }
        )
    return formatted


def scan_bytes(
    payload: bytes,
    *,
    rules_dir: Path | None = None,
    max_bytes: int = 26_214_400,
    timeout_s: int = 5,
) -> list[dict[str, Any]]:
    """Scan an in-memory byte buffer against compiled YARA rules with secret-redacted output."""
    if not payload:
        return []
    rules = compile_rules(rules_dir)
    bounded = payload[:max_bytes] if len(payload) > max_bytes else payload
    raw_matches = rules.match(data=bounded, timeout=timeout_s)
    return _format_matches(raw_matches)


def scan_text(
    text: str,
    *,
    rules_dir: Path | None = None,
    timeout_s: int = 5,
) -> list[dict[str, Any]]:
    """Scan UTF-8 text against compiled YARA rules with secret-redacted output."""
    if not text:
        return []
    return scan_bytes(text.encode("utf-8", errors="replace"), rules_dir=rules_dir, timeout_s=timeout_s)


def scan_file(
    path: Path,
    *,
    rules_dir: Path | None = None,
    max_bytes: int = 26_214_400,
    timeout_s: int = 5,
) -> list[dict[str, Any]]:
    """Read up to max_bytes from a file and scan against compiled YARA rules."""
    file_path = Path(path)
    with file_path.open("rb") as fh:
        data = fh.read(max_bytes)
    return scan_bytes(data, rules_dir=rules_dir, max_bytes=max_bytes, timeout_s=timeout_s)


def scan_zip_entries(
    archive_path: Path,
    *,
    rules_dir: Path | None = None,
    max_entry_bytes: int = 26_214_400,
    max_total_bytes: int = 104_857_600,
    timeout_s: int = 5,
) -> list[dict[str, Any]]:
    """Safely decompress ZIP/APK entries via archive_guard and merge YARA matches across members."""
    path = Path(archive_path)
    inspection = inspect_zip_archive(path)
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    bytes_scanned = 0

    with zipfile.ZipFile(path, mode="r") as zf:
        for name in inspection.entry_names:
            remaining = max_total_bytes - bytes_scanned
            if remaining <= 0:
                break
            entry_limit = min(max_entry_bytes, remaining)
            member_bytes = safe_read_zip_member(zf, name, max_entry_bytes=entry_limit)
            bytes_scanned += len(member_bytes)
            for match in scan_bytes(
                member_bytes,
                rules_dir=rules_dir,
                max_bytes=entry_limit,
                timeout_s=timeout_s,
            ):
                key = (match["namespace"], match["rule"])
                existing = merged.get(key)
                if existing is None:
                    merged[key] = match
                else:
                    for tag in match["tags"]:
                        if tag not in existing["tags"]:
                            existing["tags"].append(tag)
                    for s in match["matched_strings_redacted"]:
                        if (
                            s not in existing["matched_strings_redacted"]
                            and len(existing["matched_strings_redacted"]) < _MAX_MATCHED_STRINGS_PER_RULE
                        ):
                            existing["matched_strings_redacted"].append(s)

    return list(merged.values())


def compute_structural_fingerprint(tokens: Sequence[str]) -> str:
    """Compute canonical SHA-256 fingerprint over sorted unique non-empty structural tokens."""
    canonical = sorted({tok.strip() for tok in tokens if tok and tok.strip()})
    return hashlib.sha256("\n".join(canonical).encode("utf-8")).hexdigest()
