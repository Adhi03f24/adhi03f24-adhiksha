"""Zero-egress static C2/IOC extractor for Android APKs with provenance & deobfuscation.

Covers:
1. ``resources.arsc`` (``strings.xml`` & Firebase configs via optional ``androguard``)
2. ``assets/`` and ``res/raw/`` text/config/JS bundles (strict per-file & total caps)
3. Lightweight bounded Base64 & Hex static deobfuscation
4. Bounded native ``.so`` string extraction (keeping ``libapp.so`` & custom JNI libs,
   skipping noisy third-party engine/runtime binaries)
5. Strict benign-SDK boilerplate noise filtering (while preserving synthetic demo fixtures
   when ``execution_mode == ExecutionMode.DEMO``)
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
import time
import zipfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from xml.etree import ElementTree as ET

from adhiksha.schemas.enums import ExecutionMode
from adhiksha.security.archive_guard import (
    ArchiveSecurityError,
    inspect_zip_archive,
    safe_read_zip_member,
)
from adhiksha.security.secret_redactor import mask_telegram_token

# --- Strict performance & safety bounds ---
MAX_ASSET_ENTRY_BYTES = 10 * 1024 * 1024  # 10 MB per asset/raw file
MAX_ASSET_TOTAL_BYTES = 40 * 1024 * 1024  # 40 MB total asset/raw budget
MAX_ASSET_FILES = 200

MAX_SO_ENTRY_BYTES = 16 * 1024 * 1024  # 16 MB per native .so
MAX_SO_TOTAL_BYTES = 48 * 1024 * 1024  # 48 MB total native .so budget
MAX_SO_FILES = 40

MAX_DEOBF_CANDIDATES = 2000
MAX_DEOBF_MIN_LEN = 16
MAX_DEOBF_MAX_LEN = 512
MAX_DEOBF_TIME_SECONDS = 2.0

_ASSET_TEXT_EXTS = frozenset(
    {
        ".json",
        ".js",
        ".html",
        ".htm",
        ".txt",
        ".xml",
        ".properties",
        ".cfg",
        ".conf",
        ".ini",
        ".yaml",
        ".yml",
    }
)
_ASSET_SPECIAL_NAMES = frozenset({"index.android.bundle"})

# Noisy third-party engine/runtime .so libraries skipped during C2 string scanning.
# Explicitly does NOT include libapp.so (Flutter Dart AOT app payload) or custom JNI libs.
_SKIP_SO_PREFIXES = (
    "libflutter",
    "libreactnative",
    "libhermes",
    "libjsc",
    "libjingle_peerconnection",
    "libv8",
    "libc++_shared",
    "libfbjni",
    "libfolly_runtime",
    "libglog",
    "libyoga",
    "libimagepipeline",
    "libnative-filters",
    "libnative-imagetranscoder",
    "librealm",
    "libsqlite3",
    "libssl",
    "libcrypto",
    "libopencv_",
    "libtensorflow",
    "libunity",
    "libil2cpp",
    "libmono",
    "libfreetype",
    "libpng",
    "libjpeg",
    "libwebp",
    "libskia",
    "libicu",
    "libz",
    "libunwind",
)

# Benign boilerplate / XML namespace / placeholder hosts filtered from War Room IOCs.
_BENIGN_EXACT_HOSTS = frozenset(
    {
        "schemas.android.com",
        "www.w3.org",
        "w3.org",
        "apache.org",
        "www.apache.org",
        "ns.adobe.com",
        "adobe.com",
        "www.adobe.com",
        "xml.org",
        "www.xml.org",
        "xmlpull.org",
        "example.com",
        "www.example.com",
        "example.org",
        "example.net",
        "ietf.org",
        "www.ietf.org",
        "tools.ietf.org",
        "datatracker.ietf.org",
        "mozilla.org",
        "www.mozilla.org",
        "opensource.org",
        "creativecommons.org",
        "purl.org",
        "localhost",
        "localhost.localdomain",
    }
)
_BENIGN_HOST_SUFFIXES = (
    ".schemas.android.com",
    ".w3.org",
    ".apache.org",
    ".xml.org",
    ".example.com",
    ".example.org",
    ".example.net",
)
_BENIGN_IPS = frozenset({"127.0.0.1", "0.0.0.0", "::1"})

_URL_OR_WS_RE = re.compile(r"(?:https?|wss?)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,300}")
_FIREBASE_RE = re.compile(
    r"\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(?:firebaseio\.com|firebasedatabase\.app)\b",
    re.IGNORECASE,
)
_TELEGRAM_BOT_RE = re.compile(r"\b(?:bot)?(\d{6,12}:[A-Za-z0-9_-]{20,64})\b")
_CHAT_ID_RE = re.compile(r"(?:chat_?id[\"'\s:=]+)(-?\d{6,15})\b", re.IGNORECASE)
_IN_PHONE_RE = re.compile(
    r"(?<![\dA-Za-z_\-])(?:\+91[-.\s]?|91[-.\s]?|0)?[6-9]\d{4}[-.\s]?\d{5}(?![\dA-Za-z_])"
)
_UPI_RE = re.compile(r"\b([A-Za-z0-9._-]{3,64})@([A-Za-z]{3,32})\b")
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_ASCII_RUN_RE = re.compile(rb"[\x20-\x7e]{6,400}")
_BASE64_CAND_RE = re.compile(r"^[A-Za-z0-9+/=_-]+$")
_HEX_CAND_RE = re.compile(r"^(?:0x)?([0-9a-fA-F]+)$")
_EMAIL_TLD_SKIP = frozenset(
    {"com", "org", "net", "edu", "gov", "info", "biz", "invalid", "local", "dev", "app"}
)


@dataclass(frozen=True)
class TaggedString:
    """Extracted string paired with forensic provenance metadata."""

    text: str
    source_artifact: str
    extraction_method: str = "direct"
    resource_key: str | None = None


@dataclass
class StaticC2Hit:
    """Single validated C2/IOC finding with full provenance."""

    ioc_type: str
    value: str
    source_artifact: str
    extraction_method: str
    resource_key: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ioc_type": self.ioc_type,
            "value": self.value,
            "source_artifact": self.source_artifact,
            "extraction_method": self.extraction_method,
        }
        if self.resource_key:
            payload["resource_key"] = self.resource_key
        if self.extra:
            payload.update(self.extra)
        return payload


def is_benign_boilerplate_host(host: str | None, *, execution_mode: ExecutionMode) -> bool:
    """Return True for standard boilerplate/XML/loopback hosts that pollute War Room graphs."""
    if not host:
        return True
    lower = host.strip().lower().rstrip(".")
    if not lower:
        return True
    if execution_mode == ExecutionMode.DEMO and lower in {"127.0.0.1", "demo-phish"}:
        return False
    if lower in _BENIGN_EXACT_HOSTS or lower in _BENIGN_IPS:
        return True
    return any(lower.endswith(suffix) for suffix in _BENIGN_HOST_SUFFIXES)


def is_benign_boilerplate_url(url: str, *, execution_mode: ExecutionMode = ExecutionMode.LIVE) -> bool:
    """Return True when a URL targets standard benign XML/SDK boilerplate or loopback."""
    try:
        parsed = urlsplit(url.strip())
    except ValueError:
        return True
    host = (parsed.hostname or "").lower()
    if execution_mode == ExecutionMode.DEMO and host == "127.0.0.1" and parsed.port == 8090:
        return False
    return is_benign_boilerplate_host(host, execution_mode=execution_mode)


def is_benign_boilerplate_ip(ip_str: str, *, execution_mode: ExecutionMode = ExecutionMode.LIVE) -> bool:
    """Return True for loopback, unspecified, or invalid IPs in static APK extraction."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return True
    if execution_mode == ExecutionMode.DEMO and str(addr) == "127.0.0.1":
        return False
    return addr.is_loopback or addr.is_unspecified


def _clean_url_token(raw: str) -> str:
    return raw.rstrip(".,;:)'\"]}>\\")


def _is_printable_utf8(blob: bytes) -> bool:
    if not blob:
        return False
    try:
        text = blob.decode("utf-8")
    except UnicodeDecodeError:
        return False
    if not text:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    return (printable / len(text)) >= 0.85


def _try_decode_base64(candidate: str) -> str | None:
    if not (MAX_DEOBF_MIN_LEN <= len(candidate) <= MAX_DEOBF_MAX_LEN):
        return None
    if not _BASE64_CAND_RE.fullmatch(candidate):
        return None
    # Skip pure hex strings here so hex decoder handles them with exact provenance.
    if re.fullmatch(r"[0-9a-fA-F]+", candidate):
        return None
    padded = candidate + "=" * ((4 - len(candidate) % 4) % 4)
    for urlsafe in (False, True):
        try:
            raw = (
                base64.urlsafe_b64decode(padded.encode("ascii"))
                if urlsafe
                else base64.b64decode(padded.encode("ascii"), validate=True)
            )
        except (binascii.Error, ValueError):
            continue
        if len(raw) >= 8 and _is_printable_utf8(raw):
            return raw.decode("utf-8")
    return None


def _try_decode_hex(candidate: str) -> str | None:
    m = _HEX_CAND_RE.fullmatch(candidate)
    if not m:
        return None
    hex_body = m.group(1)
    if not (MAX_DEOBF_MIN_LEN <= len(hex_body) <= MAX_DEOBF_MAX_LEN) or len(hex_body) % 2 != 0:
        return None
    try:
        raw = bytes.fromhex(hex_body)
    except ValueError:
        return None
    if len(raw) >= 8 and _is_printable_utf8(raw):
        return raw.decode("utf-8")
    return None


def _has_c2_signal(text: str) -> bool:
    lower = text.lower()
    return (
        "http://" in lower
        or "https://" in lower
        or "ws://" in lower
        or "wss://" in lower
        or "firebaseio.com" in lower
        or "firebasedatabase.app" in lower
        or bool(_TELEGRAM_BOT_RE.search(text))
    )


def deobfuscate_tagged_strings(
    items: Sequence[TaggedString],
    *,
    max_candidates: int = MAX_DEOBF_CANDIDATES,
    max_time_s: float = MAX_DEOBF_TIME_SECONDS,
) -> tuple[list[TaggedString], int]:
    """Decode bounded Base64 & Hex strings and return newly uncovered high-signal strings."""
    decoded: list[TaggedString] = []
    seen_candidates: set[str] = set()
    deadline = time.monotonic() + max_time_s
    checked = 0

    for item in items:
        if checked >= max_candidates or time.monotonic() > deadline:
            break
        raw = item.text.strip()
        if not raw:
            continue
        # Inspect standalone string or whitespace/quote-delimited tokens inside JSON/code.
        tokens = [raw] if len(raw) <= MAX_DEOBF_MAX_LEN else []
        if not tokens or " " in raw or '"' in raw or "'" in raw:
            tokens = [t for t in re.split(r"[\s\"':,;()\[\]{}]+", raw) if MAX_DEOBF_MIN_LEN <= len(t) <= MAX_DEOBF_MAX_LEN]

        for tok in tokens:
            if checked >= max_candidates or time.monotonic() > deadline:
                break
            if tok in seen_candidates:
                continue
            seen_candidates.add(tok)
            checked += 1

            hex_text = _try_decode_hex(tok)
            if hex_text and _has_c2_signal(hex_text):
                decoded.append(
                    TaggedString(
                        text=hex_text,
                        source_artifact=item.source_artifact,
                        extraction_method="decoded_hex",
                        resource_key=item.resource_key,
                    )
                )
                continue

            b64_text = _try_decode_base64(tok)
            if b64_text and _has_c2_signal(b64_text):
                decoded.append(
                    TaggedString(
                        text=b64_text,
                        source_artifact=item.source_artifact,
                        extraction_method="decoded_base64",
                        resource_key=item.resource_key,
                    )
                )

    return decoded, checked


def extract_resources_arsc_strings(archive_path: Path) -> tuple[list[TaggedString], list[str]]:
    """Extract string values & keys from resources.arsc via optional androguard."""
    warnings: list[str] = []
    try:
        from mcp_servers.mcp_apk_re.analyzer_androguard import _silence_androguard_loguru

        _silence_androguard_loguru()
        from androguard.core.apk import APK  # type: ignore[import-untyped]
    except ImportError:
        return [], ["androguard_unavailable_for_resources_arsc"]

    try:
        apk_obj = APK(str(archive_path))
        arsc = apk_obj.get_android_resources()
    except Exception as exc:
        return [], [f"resources_arsc_open_failed:{type(exc).__name__}"]

    if arsc is None:
        return [], warnings

    results: list[TaggedString] = []
    seen: set[tuple[str | None, str]] = set()

    def _add(key: str | None, value: str) -> None:
        cleaned = value.strip()
        if len(cleaned) < 4:
            return
        sig = (key, cleaned)
        if sig in seen or len(results) >= 10_000:
            return
        seen.add(sig)
        results.append(
            TaggedString(
                text=cleaned,
                source_artifact="resources.arsc",
                extraction_method="resources_arsc",
                resource_key=key,
            )
        )

    # Primary: parsed strings XML per package/locale.
    try:
        get_xml = getattr(arsc, "get_strings_resources", None)
        if callable(get_xml):
            xml_bytes = get_xml()
            if xml_bytes:
                root = ET.fromstring(xml_bytes)  # noqa: S314
                for elem in root.iter("string"):
                    val = "".join(elem.itertext())
                    _add(elem.attrib.get("name"), val)
    except Exception as exc:
        warnings.append(f"resources_arsc_xml_parse_failed:{type(exc).__name__}")

    # Secondary: resolved resource dictionary fallback (androguard ARSCParser API).
    try:
        get_resolved = getattr(arsc, "get_resolved_strings", None)
        if callable(get_resolved):
            resolved = get_resolved() or {}
            for _pkg, locales in resolved.items():
                if not isinstance(locales, dict):
                    continue
                for _loc, entries in locales.items():
                    if not isinstance(entries, dict):
                        continue
                    for key_or_id, val in entries.items():
                        if isinstance(val, str):
                            _add(str(key_or_id), val)
    except Exception as exc:
        warnings.append(f"resources_arsc_resolved_failed:{type(exc).__name__}")

    return results, warnings


def scan_assets_and_raw_entries(
    archive_path: Path,
    *,
    max_entry_bytes: int = MAX_ASSET_ENTRY_BYTES,
    max_total_bytes: int = MAX_ASSET_TOTAL_BYTES,
    max_files: int = MAX_ASSET_FILES,
) -> tuple[list[TaggedString], list[str], int]:
    """Safely scan bounded text/config/JS files inside assets/ and res/raw/."""
    inspection = inspect_zip_archive(archive_path)
    warnings: list[str] = []
    results: list[TaggedString] = []
    total_read = 0
    files_scanned = 0

    candidates = [
        name
        for name in inspection.entry_names
        if not name.endswith("/")
        and (name.lower().startswith("assets/") or name.lower().startswith("res/raw/"))
        and (
            Path(name.lower()).suffix in _ASSET_TEXT_EXTS
            or Path(name.lower()).name in _ASSET_SPECIAL_NAMES
        )
    ]

    with zipfile.ZipFile(archive_path, mode="r") as zf:
        for name in candidates:
            if files_scanned >= max_files or total_read >= max_total_bytes:
                warnings.append("assets_scan_budget_reached")
                break
            limit = min(max_entry_bytes, max_total_bytes - total_read)
            try:
                blob = safe_read_zip_member(zf, name, max_entry_bytes=limit)
            except ArchiveSecurityError as exc:
                warnings.append(f"asset_skipped:{name}:{exc.error_code}")
                continue
            total_read += len(blob)
            files_scanned += 1
            text = blob.decode("utf-8", errors="ignore")
            for line in text.splitlines():
                stripped = line.strip()
                if len(stripped) >= 4:
                    results.append(
                        TaggedString(
                            text=stripped[:4000],
                            source_artifact=name,
                            extraction_method="asset_scan",
                        )
                    )

    return results, warnings, files_scanned


def _should_skip_so(entry_name: str) -> bool:
    base = Path(entry_name.lower()).name
    if base == "libapp.so":
        return False
    return any(base.startswith(prefix) for prefix in _SKIP_SO_PREFIXES)


def scan_native_so_strings(
    archive_path: Path,
    *,
    max_entry_bytes: int = MAX_SO_ENTRY_BYTES,
    max_total_bytes: int = MAX_SO_TOTAL_BYTES,
    max_files: int = MAX_SO_FILES,
) -> tuple[list[TaggedString], list[str], int]:
    """Extract high-signal C2 ASCII runs from custom native .so libraries (incl. libapp.so)."""
    inspection = inspect_zip_archive(archive_path)
    warnings: list[str] = []
    results: list[TaggedString] = []
    total_read = 0
    files_scanned = 0

    candidates = [
        name
        for name in inspection.entry_names
        if name.lower().startswith("lib/")
        and name.lower().endswith(".so")
        and not _should_skip_so(name)
    ]

    with zipfile.ZipFile(archive_path, mode="r") as zf:
        for name in candidates:
            if files_scanned >= max_files or total_read >= max_total_bytes:
                warnings.append("native_so_scan_budget_reached")
                break
            limit = min(max_entry_bytes, max_total_bytes - total_read)
            try:
                blob = safe_read_zip_member(zf, name, max_entry_bytes=limit)
            except ArchiveSecurityError as exc:
                warnings.append(f"so_skipped:{name}:{exc.error_code}")
                continue
            total_read += len(blob)
            files_scanned += 1
            for match in _ASCII_RUN_RE.finditer(blob):
                s = match.group(0).decode("ascii", errors="ignore").strip()
                if _has_c2_signal(s):
                    results.append(
                        TaggedString(
                            text=s,
                            source_artifact=name,
                            extraction_method="native_so_strings",
                        )
                    )

    return results, warnings, files_scanned


def extract_static_c2_from_tagged_strings(
    tagged_items: Sequence[TaggedString],
    *,
    execution_mode: ExecutionMode = ExecutionMode.LIVE,
) -> dict[str, Any]:
    """Extract deduplicated, noise-filtered IOCs with full source/method provenance."""
    hits: list[StaticC2Hit] = []
    seen_hits: set[tuple[str, str, str]] = set()

    http_urls: list[str] = []
    ws_urls: list[str] = []
    firebase_urls: list[str] = []
    ips: list[str] = []
    upi_ids: list[str] = []
    phones: list[str] = []
    chat_ids: list[str] = []
    telegram_bots: list[dict[str, Any]] = []
    seen_bot_hashes: set[str] = set()

    def _record(
        ioc_type: str,
        value: str,
        item: TaggedString,
        bucket: list[str] | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        key = (ioc_type, value, item.extraction_method)
        if key in seen_hits:
            return
        seen_hits.add(key)
        hits.append(
            StaticC2Hit(
                ioc_type=ioc_type,
                value=value,
                source_artifact=item.source_artifact,
                extraction_method=item.extraction_method,
                resource_key=item.resource_key,
                extra=extra or {},
            )
        )
        if bucket is not None and value not in bucket:
            bucket.append(value)

    for item in tagged_items:
        text = item.text

        # 1. HTTP(S) and WebSocket URLs
        for m in _URL_OR_WS_RE.finditer(text):
            url = _clean_url_token(m.group(0))
            if is_benign_boilerplate_url(url, execution_mode=execution_mode):
                continue
            scheme = urlsplit(url).scheme.lower()
            host = (urlsplit(url).hostname or "").lower()
            if scheme in {"ws", "wss"}:
                _record("websocket_url", url, item, ws_urls)
            else:
                _record("url", url, item, http_urls)
            if host.endswith(".firebaseio.com") or host.endswith(".firebasedatabase.app"):
                _record("firebase_db", url, item, firebase_urls)

        # 2. Bare Firebase hosts
        for m in _FIREBASE_RE.finditer(text):
            fb = m.group(0).lower()
            if not is_benign_boilerplate_host(fb, execution_mode=execution_mode):
                _record("firebase_db", fb, item, firebase_urls)

        # 3. Telegram bot tokens (ALWAYS masked to SHA-256!)
        for m in _TELEGRAM_BOT_RE.finditer(text):
            masked, token_sha = mask_telegram_token(m.group(0))
            if token_sha not in seen_bot_hashes:
                seen_bot_hashes.add(token_sha)
                telegram_bots.append(
                    {
                        "masked": masked,
                        "token_sha256": token_sha,
                        "chat_ids": list(chat_ids),
                        "source_artifact": item.source_artifact,
                        "extraction_method": item.extraction_method,
                    }
                )
            _record("telegram_bot_token", masked, item, extra={"token_sha256": token_sha})

        # 4. Telegram chat IDs
        for m in _CHAT_ID_RE.finditer(text):
            cid = m.group(1)
            _record("telegram_chat_id", cid, item, chat_ids)

        # 5. Standalone IPs (excluding boilerplate/loopback)
        scrubbed = _URL_OR_WS_RE.sub(" ", text)
        for m in _IPV4_RE.finditer(scrubbed):
            cand = m.group(0)
            try:
                canon = str(ipaddress.IPv4Address(cand))
            except ValueError:
                continue
            if not is_benign_boilerplate_ip(canon, execution_mode=execution_mode):
                _record("ip", canon, item, ips)

        # 6. Indian SMS-forwarding phone numbers
        for m in _IN_PHONE_RE.finditer(text):
            digits = re.sub(r"\D", "", m.group(0))
            if len(digits) == 10:
                norm = f"+91{digits}"
            elif len(digits) == 11 and digits.startswith("0"):
                norm = f"+91{digits[1:]}"
            elif len(digits) == 12 and digits.startswith("91"):
                norm = f"+{digits}"
            else:
                continue
            _record("phone", norm, item, phones)

        # 7. UPI IDs (strict handle length >= 3 alpha, excluding email TLDs)
        for m in _UPI_RE.finditer(text):
            local = m.group(1).lower()
            handle = m.group(2).lower()
            if handle in _EMAIL_TLD_SKIP:
                continue
            vpa = f"{local}@{handle}"
            _record("upi_id", vpa, item, upi_ids)

    return {
        "hardcoded_urls": http_urls,
        "websocket_urls": ws_urls,
        "firebase_urls": firebase_urls,
        "hardcoded_ips": ips,
        "telegram_bots": telegram_bots,
        "telegram_chat_ids": chat_ids,
        "upi_ids": upi_ids,
        "phone_numbers": phones,
        "ioc_provenance": [h.to_dict() for h in hits],
    }


def run_enhanced_static_c2_scan(
    archive_path: Path,
    *,
    dex_strings: Sequence[str] = (),
    execution_mode: ExecutionMode = ExecutionMode.LIVE,
) -> tuple[dict[str, Any], list[str]]:
    """Run full offline C2 extraction across DEX, resources.arsc, assets/raw, Base64/Hex, and .so."""
    warnings: list[str] = []
    pool: list[TaggedString] = [
        TaggedString(text=s, source_artifact="classes.dex", extraction_method="dex_strings")
        for s in dex_strings
        if s and len(s) >= 4
    ]

    arsc_items, arsc_warn = extract_resources_arsc_strings(archive_path)
    warnings.extend(arsc_warn)
    pool.extend(arsc_items)

    asset_items, asset_warn, asset_files = scan_assets_and_raw_entries(archive_path)
    warnings.extend(asset_warn)
    pool.extend(asset_items)

    deobf_items, deobf_checked = deobfuscate_tagged_strings(pool)
    pool.extend(deobf_items)

    so_items, so_warn, so_files = scan_native_so_strings(archive_path)
    warnings.extend(so_warn)
    pool.extend(so_items)

    extracted = extract_static_c2_from_tagged_strings(pool, execution_mode=execution_mode)
    extracted["static_c2_stats"] = {
        "resources_arsc_strings": len(arsc_items),
        "asset_files_scanned": asset_files,
        "asset_strings": len(asset_items),
        "deobf_candidates_checked": deobf_checked,
        "deobf_hits": len(deobf_items),
        "so_files_scanned": so_files,
        "so_signal_strings": len(so_items),
    }
    return extracted, warnings
