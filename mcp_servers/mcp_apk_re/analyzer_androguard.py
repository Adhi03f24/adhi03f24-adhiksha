"""Fallback APK string/IOC extractor and optional Androguard AXML/DEX integration."""

from __future__ import annotations

import contextlib
import ipaddress
import re
import zipfile
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from adhiksha.schemas.enums import ExecutionMode, IOCType
from adhiksha.security.archive_guard import (
    DEFAULT_MAX_ENTRY_BYTES,
    ArchiveSecurityError,
    inspect_zip_archive,
    safe_read_zip_member,
)
from adhiksha.security.ioc_validator import extract_iocs_from_text
from adhiksha.security.secret_redactor import mask_telegram_token, redact_secrets

_ASCII_PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{4,512}")
_UTF16LE_PRINTABLE_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,256}")
_TELEGRAM_RAW_RE = re.compile(r"\b(?:bot)?(\d{6,12}:[A-Za-z0-9_-]{20,64})\b")
_STANDALONE_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_URL_SPAN_RE = re.compile(r"https?://[^\s<>\"'\)\]}|]+")

_SKIP_BINARY_EXTS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".bmp",
        ".ico",
        ".so",
        ".rsa",
        ".dsa",
        ".ec",
        ".ogg",
        ".mp3",
        ".mp4",
        ".wav",
        ".ttf",
        ".otf",
        ".woff",
        ".woff2",
        ".arsc",
    }
)
_MAX_EXCERPT_LINES = 200
_MAX_EXCERPT_LINE_CHARS = 500
_MAX_SINGLE_TEXT_READ = 10 * 1024 * 1024
_API_KEY_KINDS = frozenset(
    {
        "google_api_key",
        "openai_or_anthropic_key",
        "github_token",
        "aws_access_key",
        "generic_kv_secret",
    }
)


def has_valid_dalvik_dex_magic(dex_bytes: bytes) -> bool:
    """Return True when bytes start with Dalvik DEX magic ``b'dex\\n'``."""
    return len(dex_bytes) >= 8 and dex_bytes[:4] == b"dex\n"


def _silence_androguard_loguru() -> None:
    with contextlib.suppress(Exception):
        from loguru import logger as _loguru_logger  # type: ignore[import-untyped]

        _loguru_logger.disable("androguard")


def parse_binary_axml_with_androguard(manifest_bytes: bytes) -> bytes | None:
    """Attempt binary AXML decoding via optional androguard installation."""
    try:
        _silence_androguard_loguru()
        from androguard.core.axml import AXMLPrinter  # type: ignore[import-untyped]

        printer = AXMLPrinter(manifest_bytes)
        xml_obj = printer.get_xml_obj()
        if xml_obj is None:
            return None
        from xml.etree import ElementTree as ET

        return ET.tostring(xml_obj, encoding="utf-8", xml_declaration=True)
    except Exception:
        return None


def extract_apk_certificates_with_androguard(
    apk_path: Path,
) -> tuple[list[tuple[bytes, str]], list[str]]:
    """Extract DER signing certificates in priority order: v3 -> v2 -> v1."""
    warnings: list[str] = []
    try:
        _silence_androguard_loguru()
        from androguard.core.apk import APK  # type: ignore[import-untyped]
    except ImportError:
        return [], ["androguard_unavailable_for_v2_v3_certs"]

    try:
        apk_obj = APK(str(apk_path))
    except Exception as exc:
        return [], [f"androguard_apk_open_failed:{type(exc).__name__}"]

    def _collect(method_name: str) -> list[bytes]:
        fn = getattr(apk_obj, method_name, None)
        if not callable(fn):
            return []
        try:
            raw_list = fn()
        except Exception as exc:
            warnings.append(f"{method_name}_failed:{type(exc).__name__}")
            return []
        out: list[bytes] = []
        for item in raw_list or []:
            if isinstance(item, (bytes, bytearray)):
                out.append(bytes(item))
            elif hasattr(item, "dump"):
                try:
                    out.append(bytes(item.dump()))
                except Exception as exc:
                    warnings.append(f"{method_name}_dump_failed:{type(exc).__name__}")
        return out

    # Strict priority order: APK Signature Scheme v3 -> v2 -> v1.
    for method_name, scheme in (
        ("get_certificates_der_v3", "v3"),
        ("get_certificates_der_v2", "v2"),
        ("get_certificates_der_v1", "v1"),
    ):
        ders = _collect(method_name)
        if ders:
            return [(der, scheme) for der in ders], warnings

    # Final fallback: generic get_certificates() (older/mixed androguard APIs).
    generic_fn = getattr(apk_obj, "get_certificates", None)
    if callable(generic_fn):
        try:
            items = generic_fn() or []
            ders = []
            for item in items:
                if isinstance(item, (bytes, bytearray)):
                    ders.append(bytes(item))
                elif hasattr(item, "dump"):
                    ders.append(bytes(item.dump()))
            if ders:
                return [(der, "v1") for der in ders], warnings
        except Exception as exc:
            warnings.append(f"get_certificates_failed:{type(exc).__name__}")

    return [], warnings


def _extract_androguard_dex_strings(dex_bytes: bytes, *, max_strings: int) -> list[str] | None:
    if not has_valid_dalvik_dex_magic(dex_bytes):
        return None
    try:
        from androguard.core.dex import DEX  # type: ignore[import-untyped]

        dex_obj = DEX(dex_bytes)
        raw_strings = dex_obj.get_strings()
        return [str(s) for s in raw_strings[:max_strings]]
    except Exception:
        return None


def extract_printable_strings(
    data: bytes,
    *,
    max_strings: int = 5000,
) -> tuple[list[str], bool]:
    """Extract deduplicated printable UTF-8/ASCII/UTF-16LE strings from a byte buffer."""
    if max_strings <= 0 or not data:
        return [], False

    results: list[str] = []
    seen: set[str] = set()
    truncated = False

    def _add(candidate: str) -> bool:
        nonlocal truncated
        cleaned = candidate.strip()
        if len(cleaned) < 4 or cleaned in seen:
            return True
        if len(results) >= max_strings:
            truncated = True
            return False
        seen.add(cleaned)
        results.append(cleaned)
        return True

    # Prefer line-oriented UTF-8 extraction for text-like stubs/properties/assets.
    if b"\x00" not in data[:4096]:
        try:
            decoded_text = data.decode("utf-8")
            for line in decoded_text.splitlines():
                if not _add(line):
                    return results, True
            return results, truncated
        except UnicodeDecodeError:
            pass

    for match in _ASCII_PRINTABLE_RE.finditer(data):
        if not _add(match.group(0).decode("ascii", errors="ignore")):
            return results, True

    for match in _UTF16LE_PRINTABLE_RE.finditer(data):
        if not _add(match.group(0).decode("utf-16le", errors="ignore")):
            return results, True

    return results, truncated


def _entry_priority(name: str) -> tuple[int, str]:
    lower = name.lower()
    if lower.startswith("classes") and lower.endswith(".dex"):
        return (0, name)
    if lower.startswith("assets/"):
        return (1, name)
    if lower.startswith("meta-inf/"):
        return (2, name)
    if lower.startswith("res/"):
        return (3, name)
    return (4, name)


def scan_archive_for_strings(
    archive_path: Path,
    *,
    max_strings: int = 5000,
    include_dex: bool = True,
    max_entry_bytes: int = DEFAULT_MAX_ENTRY_BYTES,
) -> tuple[list[str], bool, list[str]]:
    """Safely read scannable archive entries and extract bounded printable strings."""
    inspection = inspect_zip_archive(archive_path)
    warnings: list[str] = list(inspection.warnings)
    collected: list[str] = []
    seen: set[str] = set()
    truncated = False

    ordered_entries = sorted(inspection.entry_names, key=_entry_priority)
    entry_limit = min(max_entry_bytes, _MAX_SINGLE_TEXT_READ)

    with zipfile.ZipFile(archive_path, mode="r") as zf:
        for name in ordered_entries:
            lower = name.lower()
            if name.endswith("/"):
                continue
            if not include_dex and lower.startswith("classes") and lower.endswith(".dex"):
                continue
            ext = Path(lower).suffix
            if ext in _SKIP_BINARY_EXTS:
                continue
            try:
                member_bytes = safe_read_zip_member(zf, name, max_entry_bytes=entry_limit)
            except ArchiveSecurityError as exc:
                warnings.append(f"entry_skipped:{name}:{exc.error_code}")
                continue

            remaining = max_strings - len(collected)
            if remaining <= 0:
                truncated = True
                break

            member_strings: list[str] | None = None
            member_truncated = False
            if lower.startswith("classes") and lower.endswith(".dex"):
                member_strings = _extract_androguard_dex_strings(
                    member_bytes,
                    max_strings=remaining + 1,
                )
                if member_strings is not None and len(member_strings) > remaining:
                    member_strings = member_strings[:remaining]
                    member_truncated = True

            if member_strings is None:
                member_strings, member_truncated = extract_printable_strings(
                    member_bytes,
                    max_strings=remaining,
                )

            for item in member_strings:
                if item not in seen:
                    if len(collected) >= max_strings:
                        truncated = True
                        break
                    seen.add(item)
                    collected.append(item)
            if member_truncated:
                truncated = True
            if len(collected) >= max_strings:
                break

    return collected, truncated, warnings


def _extract_standalone_ips(lines: Sequence[str]) -> list[str]:
    ips: list[str] = []
    seen: set[str] = set()
    for line in lines:
        scrubbed = _URL_SPAN_RE.sub(" ", line)
        for match in _STANDALONE_IPV4_RE.finditer(scrubbed):
            candidate = match.group(0)
            try:
                canonical = str(ipaddress.IPv4Address(candidate))
            except ValueError:
                continue
            if canonical not in seen:
                seen.add(canonical)
                ips.append(canonical)
    return ips


def _dedupe_preserve(items: Sequence[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def extract_iocs_from_strings(
    strings: Sequence[str],
    *,
    execution_mode: ExecutionMode | str = ExecutionMode.DEMO,
    source_tool_call_id: str = "tc_apk_iocs",
    source_artifact_id: str | None = None,
) -> dict[str, Any]:
    """Extract normalized, secret-masked IOCs and redacted string excerpts from APK strings."""
    joined = "\n".join(strings)
    ioc_records = extract_iocs_from_text(
        joined,
        source_tool_call_id=source_tool_call_id,
        discovered_by_agent="mcp_apk_re",
        source_artifact_id=source_artifact_id,
        execution_mode=execution_mode,  # type: ignore[arg-type]
    )

    hardcoded_urls: list[str] = []
    firebase_hosts: list[str] = []
    upi_ids: list[str] = []
    phone_numbers: list[str] = []
    emails: list[str] = []
    analytics_ids: list[str] = []
    developer_build_paths: list[str] = []
    chat_ids: list[str] = []

    exec_mode = (
        execution_mode
        if isinstance(execution_mode, ExecutionMode)
        else ExecutionMode(str(execution_mode).lower())
    )
    from mcp_servers.mcp_apk_re.static_c2_extractor import (
        is_benign_boilerplate_ip,
        is_benign_boilerplate_url,
    )

    for rec in ioc_records:
        if rec.ioc_type == IOCType.URL:
            if not is_benign_boilerplate_url(rec.normalized_value, execution_mode=exec_mode):
                hardcoded_urls.append(rec.normalized_value)
        elif rec.ioc_type == IOCType.FIREBASE_DB:
            firebase_hosts.append(rec.normalized_value)
        elif rec.ioc_type == IOCType.UPI_ID:
            upi_ids.append(rec.normalized_value)
        elif rec.ioc_type == IOCType.PHONE:
            phone_numbers.append(rec.normalized_value)
        elif rec.ioc_type == IOCType.EMAIL:
            emails.append(rec.normalized_value)
        elif rec.ioc_type == IOCType.ANALYTICS_ID:
            analytics_ids.append(rec.normalized_value)
        elif rec.ioc_type == IOCType.DEV_BUILD_PATH:
            developer_build_paths.append(rec.normalized_value)
        elif rec.ioc_type == IOCType.TELEGRAM_CHAT_ID:
            chat_ids.append(rec.normalized_value)

    # Prefer full URLs when a Firebase DB host appears inside an extracted URL.
    firebase_urls: list[str] = []
    for host in _dedupe_preserve(firebase_hosts):
        matching_url = next(
            (u for u in hardcoded_urls if (urlsplit(u).hostname or "").lower() == host.lower()),
            None,
        )
        firebase_urls.append(matching_url if matching_url is not None else host)

    # Mask Telegram bot tokens immediately — raw tokens are never stored or returned.
    deduped_chat_ids = _dedupe_preserve(chat_ids)
    telegram_bots: list[dict[str, Any]] = []
    seen_bot_hashes: set[str] = set()
    for match in _TELEGRAM_RAW_RE.finditer(joined):
        masked, token_sha256 = mask_telegram_token(match.group(0))
        if token_sha256 not in seen_bot_hashes:
            seen_bot_hashes.add(token_sha256)
            telegram_bots.append(
                {
                    "masked": masked,
                    "token_sha256": token_sha256,
                    "chat_ids": list(deduped_chat_ids),
                }
            )

    # Capture non-Telegram API keys/secrets with masking and SHA-256 hash only.
    _, redaction_matches = redact_secrets(joined)
    api_keys: list[dict[str, str]] = []
    seen_key_hashes: set[str] = set()
    for red in redaction_matches:
        if red.kind in _API_KEY_KINDS and red.sha256_hash not in seen_key_hashes:
            seen_key_hashes.add(red.sha256_hash)
            api_keys.append(
                {
                    "masked": red.masked_value,
                    "provider_hint": red.kind,
                    "key_sha256": red.sha256_hash,
                }
            )

    strings_excerpt_redacted: list[str] = []
    for item in strings:
        if len(strings_excerpt_redacted) >= _MAX_EXCERPT_LINES:
            break
        redacted_line, _ = redact_secrets(item)
        if redacted_line:
            strings_excerpt_redacted.append(redacted_line[:_MAX_EXCERPT_LINE_CHARS])

    return {
        "hardcoded_urls": _dedupe_preserve(hardcoded_urls),
        "hardcoded_ips": [
            ip
            for ip in _extract_standalone_ips(strings)
            if not is_benign_boilerplate_ip(ip, execution_mode=exec_mode)
        ],
        "telegram_bots": telegram_bots,
        "firebase_urls": _dedupe_preserve(firebase_urls),
        "api_keys": api_keys,
        "upi_ids": _dedupe_preserve(upi_ids),
        "phone_numbers": _dedupe_preserve(phone_numbers),
        "emails": _dedupe_preserve(emails),
        "analytics_ids": _dedupe_preserve(analytics_ids),
        "developer_build_paths": _dedupe_preserve(developer_build_paths),
        "strings_excerpt_redacted": strings_excerpt_redacted,
    }
