"""Deterministic IOC validation, normalization, ID hashing, and text extraction."""

from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import re
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit, urlunsplit

from adhiksha.schemas.artifacts import IOCRecord
from adhiksha.schemas.enums import ConfidenceLevel, ExecutionMode, IOCType, ProviderMode
from adhiksha.security.secret_redactor import hash_secret, mask_telegram_token

_UTR_RE = re.compile(r"^\d{12}$")
_UPI_RE = re.compile(r"^[a-z0-9._-]{2,256}@[a-z0-9]{2,64}$")
_EMAIL_RE = re.compile(r"^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,63}$")
_EMAIL_TLD_EXCLUSIONS = frozenset(
    {"com", "org", "net", "in", "edu", "gov", "invalid", "io", "co", "uk", "us", "info", "biz"}
)
_E164_RE = re.compile(r"^\+[1-9]\d{6,14}$")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]+)$")
_BTC_LEGACY_RE = re.compile(r"^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$")
_BTC_BECH32_RE = re.compile(r"^bc1[02-9ac-hj-np-z]{11,71}$")
_ETH_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_TRC20_LIVE_RE = re.compile(r"^T[1-9A-HJ-NP-Za-km-z]{33}$")
_TRC20_DEMO_RE = re.compile(r"^T(?:Test)?Demo[A-Za-z0-9]{20,34}$")
_BANK_IFSC_RE = re.compile(r"^[A-Z]{4}0[A-Z0-9]{6}$")
_BANK_ACCT_RE = re.compile(r"^[A-Z0-9_-]{4,40}$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_TELEGRAM_RAW_RE = re.compile(r"^(?:bot)?(\d{6,12}:[A-Za-z0-9_-]{20,64})$")
_TELEGRAM_CHAT_ID_RE = re.compile(r"^-?\d{5,16}$")
_FIREBASE_LIVE_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(?:firebaseio\.com|firebasedatabase\.app)$")
_FIREBASE_DEMO_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?-default-rtdb\.invalid$")
_ANALYTICS_RE = re.compile(r"^(?:G-[A-Z0-9]{6,}|UA-\d{4,10}-\d{1,4}|GTM-[A-Z0-9]{4,})$")
_INT_STR_RE = re.compile(r"^[+-]?\d+$")
_DEV_BUILD_PATH_RE = re.compile(
    r"^(?:[A-Za-z]:\\Users\\[^\\\r\n]{1,200}(?:\\[^\r\n]{0,300})?|"
    r"/Users/[^/\r\n]{1,200}(?:/[^\r\n]{0,300})?|"
    r"/home/[^/\r\n]{1,200}(?:/[^\r\n]{0,300})?)$"
)
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")

# Text-extraction patterns (applied in deterministic priority order).
_EXTRACT_TG_TOKEN_RE = re.compile(r"\b(?:bot)?(\d{6,12}:[A-Za-z0-9_-]{20,64})\b")
_EXTRACT_URL_RE = re.compile(r"https?://[^\s<>\"'\)\]}|]+")
_EXTRACT_FIREBASE_RE = re.compile(
    r"\b([a-zA-Z0-9-]+(?:\.(?:firebaseio\.com|firebasedatabase\.app)|-default-rtdb\.invalid))\b",
    re.IGNORECASE,
)
_EXTRACT_ANALYTICS_RE = re.compile(r"\b(?:G-[A-Z0-9]{6,}|UA-\d{4,10}-\d{1,4}|GTM-[A-Z0-9]{4,})\b")
_EXTRACT_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}\b")
_EXTRACT_UPI_RE = re.compile(r"\b[A-Za-z0-9._-]{2,64}@[A-Za-z0-9]{2,32}\b")
_EXTRACT_IN_PHONE_RE = re.compile(r"(?<![\dA-Za-z_\-])(?:\+91[-.\s]?|91[-.\s]?|0)?[6-9]\d{4}[-.\s]?\d{5}(?![\dA-Za-z_])")
_EXTRACT_UTR_RE = re.compile(r"(?<![\d+])\d{12}(?!\d)")
_EXTRACT_ETH_RE = re.compile(r"\b0x[0-9a-fA-F]{40}\b")
_EXTRACT_BTC_RE = re.compile(r"\b(?:bc1[02-9ac-hj-np-z]{11,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
_EXTRACT_TRC20_LIVE_RE = re.compile(r"\bT[1-9A-HJ-NP-Za-km-z]{33}\b")
_EXTRACT_TRC20_DEMO_RE = re.compile(r"\bT(?:Test)?Demo[A-Za-z0-9]{20,34}\b")
_EXTRACT_BANK_RE = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}:[A-Z0-9_-]{4,40}\b")
_EXTRACT_BUILD_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\Users\\[^\s\"'<>|]{2,240}|/(?:Users|home)/[^\s\"'<>|]{2,240})"
)
_EXTRACT_TG_CHAT_RE = re.compile(r"(?:chat[_-]?id\s*[:=]\s*|\B)(-100\d{7,13})\b", re.IGNORECASE)
_DEMO_HOSTNAMES = frozenset({"demo-phish", "127.0.0.1", "localhost"})


@dataclass(frozen=True)
class ValidatedIOC:
    ioc_type: IOCType
    normalized_value: str
    display_value: str
    raw_value_hash: str
    ioc_id: str
    tags: tuple[str, ...] = ()


def compute_ioc_id(ioc_type: IOCType, normalized_value: str) -> str:
    """Compute canonical 16-hex IOC identifier: sha256(f'{ioc_type.value}:{normalized_value}')[:16]."""
    return hashlib.sha256(f"{ioc_type.value}:{normalized_value}".encode()).hexdigest()[:16]


def _make_validated(
    ioc_type: IOCType,
    normalized_value: str,
    raw_value: str,
    *,
    display_value: str | None = None,
    raw_value_hash: str | None = None,
    tags: tuple[str, ...] = (),
) -> ValidatedIOC:
    return ValidatedIOC(
        ioc_type=ioc_type,
        normalized_value=normalized_value,
        display_value=display_value if display_value is not None else normalized_value,
        raw_value_hash=raw_value_hash if raw_value_hash is not None else hash_secret(raw_value.strip()),
        ioc_id=compute_ioc_id(ioc_type, normalized_value),
        tags=tags,
    )


def _normalize_mode(execution_mode: ExecutionMode | Literal["demo", "live"]) -> ExecutionMode:
    if isinstance(execution_mode, ExecutionMode):
        return execution_mode
    return ExecutionMode(execution_mode.lower())


def _is_valid_domain_labels(ascii_domain: str) -> bool:
    if len(ascii_domain) > 253 or ".." in ascii_domain:
        return False
    labels = ascii_domain.split(".")
    if len(labels) < 2:
        return False
    if not all(_DOMAIN_LABEL_RE.match(label) for label in labels):
        return False
    return bool(_TLD_RE.match(labels[-1]))


def _validate_domain(raw: str, mode: ExecutionMode) -> ValidatedIOC | None:
    cleaned = raw.strip().rstrip(".")
    if not cleaned or "://" in cleaned or "/" in cleaned or any(ch.isspace() for ch in cleaned):
        return None
    try:
        # Reject IP literals in DOMAIN slot.
        ipaddress.ip_address(cleaned)
        return None
    except ValueError:
        pass
    try:
        ascii_domain = cleaned.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None

    if mode == ExecutionMode.DEMO and ascii_domain == "demo-phish":
        return _make_validated(IOCType.DOMAIN, ascii_domain, raw, tags=("synthetic_demo",))
    if not _is_valid_domain_labels(ascii_domain):
        return None
    if ascii_domain.endswith(".invalid"):
        if mode == ExecutionMode.DEMO:
            return _make_validated(IOCType.DOMAIN, ascii_domain, raw, tags=("synthetic_demo",))
        return None
    return _make_validated(IOCType.DOMAIN, ascii_domain, raw)


def _validate_url(raw: str, mode: ExecutionMode) -> ValidatedIOC | None:
    cleaned = raw.strip()
    if not cleaned or _CTRL_RE.search(cleaned):
        return None
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is not None and not (1 <= port <= 65535):
        return None

    host = parsed.hostname.lower().rstrip(".")
    tags: list[str] = []
    is_ip = False
    try:
        ip_obj = ipaddress.ip_address(host)
        host = str(ip_obj)
        is_ip = True
    except ValueError:
        try:
            host = host.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return None

    if not is_ip:
        if mode == ExecutionMode.DEMO and host in _DEMO_HOSTNAMES:
            tags.append("synthetic_demo")
        elif host.endswith(".invalid") and _is_valid_domain_labels(host):
            if mode != ExecutionMode.DEMO:
                return None
            tags.append("synthetic_demo")
        elif not _is_valid_domain_labels(host):
            return None
    elif mode == ExecutionMode.DEMO and host == "127.0.0.1":
        tags.append("synthetic_demo")

    netloc_host = f"[{host}]" if ":" in host else host
    default_port = 80 if scheme == "http" else 443
    netloc = netloc_host if (port is None or port == default_port) else f"{netloc_host}:{port}"
    path = parsed.path or ""
    normalized = urlunsplit((scheme, netloc, path, parsed.query, ""))
    return _make_validated(IOCType.URL, normalized, raw, tags=tuple(tags))


def _validate_phone(raw: str) -> ValidatedIOC | None:
    compact = re.sub(r"[\s\-().]", "", raw.strip())
    if not compact:
        return None
    if re.fullmatch(r"[6-9]\d{9}", compact):
        compact = f"+91{compact}"
    elif re.fullmatch(r"0[6-9]\d{9}", compact):
        compact = f"+91{compact[1:]}"
    elif re.fullmatch(r"91[6-9]\d{9}", compact):
        compact = f"+{compact}"
    if not _E164_RE.fullmatch(compact):
        return None
    return _make_validated(IOCType.PHONE, compact, raw)


def _validate_firebase(raw: str, mode: ExecutionMode) -> ValidatedIOC | None:
    cleaned = raw.strip()
    if "://" in cleaned:
        parsed = urlsplit(cleaned)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return None
        host = parsed.hostname.lower().rstrip(".")
    else:
        host = cleaned.split("/", 1)[0].lower().rstrip(".")
    if _FIREBASE_LIVE_RE.fullmatch(host):
        return _make_validated(IOCType.FIREBASE_DB, host, raw)
    if mode == ExecutionMode.DEMO and _FIREBASE_DEMO_RE.fullmatch(host):
        return _make_validated(IOCType.FIREBASE_DB, host, raw, tags=("synthetic_demo",))
    return None


def validate_ioc(
    ioc_type: IOCType | str,
    raw_value: str,
    *,
    execution_mode: ExecutionMode | Literal["demo", "live"] = ExecutionMode.LIVE,
) -> ValidatedIOC | None:
    """Validate and normalize a candidate IOC; return None if malformed or disallowed for mode."""
    if not isinstance(raw_value, str):
        return None
    raw = raw_value.strip()
    if not raw or _CTRL_RE.search(raw):
        return None

    try:
        kind = ioc_type if isinstance(ioc_type, IOCType) else IOCType(str(ioc_type).lower())
    except ValueError:
        return None
    mode = _normalize_mode(execution_mode)

    if kind == IOCType.UTR_NUMBER:
        digits = re.sub(r"[\s-]", "", raw)
        if not _UTR_RE.fullmatch(digits) or len(set(digits)) == 1:
            return None
        return _make_validated(kind, digits, raw)

    if kind == IOCType.UPI_ID:
        lower = raw.lower()
        if not _UPI_RE.fullmatch(lower):
            return None
        _, handle = lower.split("@", 1)
        if handle in _EMAIL_TLD_EXCLUSIONS:
            return None
        return _make_validated(kind, lower, raw)

    if kind == IOCType.PHONE:
        return _validate_phone(raw)

    if kind == IOCType.DOMAIN:
        return _validate_domain(raw, mode)

    if kind == IOCType.URL:
        return _validate_url(raw, mode)

    if kind == IOCType.IP:
        try:
            canonical = str(ipaddress.ip_address(raw))
        except ValueError:
            return None
        return _make_validated(kind, canonical, raw)

    if kind == IOCType.CRYPTO_BTC:
        if _BTC_LEGACY_RE.fullmatch(raw):
            return _make_validated(kind, raw, raw)
        if _BTC_BECH32_RE.fullmatch(raw.lower()):
            return _make_validated(kind, raw.lower(), raw)
        return None

    if kind == IOCType.CRYPTO_ETH:
        if not _ETH_RE.fullmatch(raw):
            return None
        return _make_validated(kind, raw.lower(), raw)

    if kind == IOCType.CRYPTO_TRC20:
        if _TRC20_LIVE_RE.fullmatch(raw):
            return _make_validated(kind, raw, raw)
        if mode == ExecutionMode.DEMO and _TRC20_DEMO_RE.fullmatch(raw):
            return _make_validated(kind, raw, raw, tags=("synthetic_demo_wallet",))
        return None

    if kind == IOCType.BANK_ACCOUNT:
        if ":" not in raw:
            return None
        ifsc_raw, acct_raw = raw.split(":", 1)
        ifsc = ifsc_raw.strip().upper()
        acct = acct_raw.strip().upper()
        if not (_BANK_IFSC_RE.fullmatch(ifsc) and _BANK_ACCT_RE.fullmatch(acct)):
            return None
        return _make_validated(kind, f"{ifsc}:{acct}", raw)

    if kind == IOCType.TELEGRAM_BOT_HASH:
        if _SHA256_HEX_RE.fullmatch(raw):
            digest = raw.lower()
            return _make_validated(
                kind,
                digest,
                digest,
                display_value=f"sha256:{digest[:12]}",
                raw_value_hash=digest,
            )
        if _TELEGRAM_RAW_RE.fullmatch(raw):
            masked, digest = mask_telegram_token(raw)
            return _make_validated(
                kind,
                digest,
                digest,
                display_value=masked,
                raw_value_hash=digest,
                tags=("masked_telegram_token",),
            )
        return None

    if kind == IOCType.TELEGRAM_CHAT_ID:
        if not _TELEGRAM_CHAT_ID_RE.fullmatch(raw):
            return None
        return _make_validated(kind, raw, raw)

    if kind == IOCType.FIREBASE_DB:
        return _validate_firebase(raw, mode)

    if kind == IOCType.ANALYTICS_ID:
        upper = raw.upper()
        if not _ANALYTICS_RE.fullmatch(upper):
            return None
        return _make_validated(kind, upper, raw)

    if kind in {
        IOCType.SSL_CERT_SHA256,
        IOCType.SIGNING_CERT_SHA256,
        IOCType.APK_SHA256,
        IOCType.YARA_KIT_HASH,
    }:
        if not _SHA256_HEX_RE.fullmatch(raw):
            return None
        return _make_validated(kind, raw.lower(), raw)

    if kind == IOCType.FAVICON_MMH3:
        if not _INT_STR_RE.fullmatch(raw):
            return None
        val = int(raw)
        if not (-(2**31) <= val <= (2**31) - 1):
            return None
        return _make_validated(kind, str(val), raw)

    if kind == IOCType.DEV_BUILD_PATH:
        if len(raw) > 512 or not _DEV_BUILD_PATH_RE.fullmatch(raw):
            return None
        return _make_validated(kind, raw, raw)

    if kind == IOCType.EMAIL:
        lower = raw.lower()
        if not _EMAIL_RE.fullmatch(lower):
            return None
        _, dom = lower.split("@", 1)
        if dom.endswith(".invalid"):
            if mode != ExecutionMode.DEMO:
                return None
            return _make_validated(kind, lower, raw, tags=("synthetic_demo",))
        return _make_validated(kind, lower, raw)

    if kind == IOCType.ALIAS:
        if not (2 <= len(raw) <= 128):
            return None
        return _make_validated(kind, raw, raw)

    return None


def to_ioc_record(
    validated: ValidatedIOC,
    *,
    source_tool_call_id: str,
    discovered_by_agent: str,
    source_artifact_id: str | None = None,
    confidence: ConfidenceLevel = ConfidenceLevel.MEDIUM,
    provider_mode: ProviderMode = ProviderMode.LIVE,
    pivot_depth: int = 0,
    first_seen_utc: dt.datetime | None = None,
    extra_tags: list[str] | None = None,
    metadata: dict[str, object] | None = None,
) -> IOCRecord:
    """Convert a ValidatedIOC into the canonical Pydantic IOCRecord schema."""
    tags = list(validated.tags)
    if extra_tags:
        for tag in extra_tags:
            if tag not in tags:
                tags.append(tag)
    return IOCRecord(
        ioc_id=validated.ioc_id,
        ioc_type=validated.ioc_type,
        normalized_value=validated.normalized_value,
        display_value=validated.display_value,
        raw_value_hash=validated.raw_value_hash,
        source_artifact_id=source_artifact_id,
        source_tool_call_id=source_tool_call_id,
        discovered_by_agent=discovered_by_agent,
        pivot_depth=pivot_depth,
        confidence=confidence,
        provider_mode=provider_mode,
        first_seen_utc=first_seen_utc or dt.datetime.now(dt.UTC),
        tags=tags,
        metadata=dict(metadata) if metadata else {},
    )


def _overlaps(span: tuple[int, int], occupied: list[tuple[int, int]]) -> bool:
    start, end = span
    return any(start < occ_end and end > occ_start for occ_start, occ_end in occupied)


def extract_iocs_from_text(
    text: str,
    *,
    source_tool_call_id: str,
    discovered_by_agent: str,
    source_artifact_id: str | None = None,
    execution_mode: ExecutionMode | Literal["demo", "live"] = ExecutionMode.LIVE,
    provider_mode: ProviderMode = ProviderMode.LIVE,
    confidence: ConfidenceLevel = ConfidenceLevel.MEDIUM,
    pivot_depth: int = 0,
    metadata: dict[str, object] | None = None,
) -> list[IOCRecord]:
    """Deterministically extract and validate supported IOCs from free text (deduplicated by ioc_id)."""
    if not text:
        return []
    mode = _normalize_mode(execution_mode)
    records: list[IOCRecord] = []
    seen_ids: set[str] = set()
    claimed_spans: list[tuple[int, int]] = []
    email_spans: list[tuple[int, int]] = []
    now = dt.datetime.now(dt.UTC)

    def _add(validated: ValidatedIOC | None) -> bool:
        if validated is None or validated.ioc_id in seen_ids:
            return False
        seen_ids.add(validated.ioc_id)
        records.append(
            to_ioc_record(
                validated,
                source_tool_call_id=source_tool_call_id,
                discovered_by_agent=discovered_by_agent,
                source_artifact_id=source_artifact_id,
                confidence=confidence,
                provider_mode=provider_mode,
                pivot_depth=pivot_depth,
                first_seen_utc=now,
                metadata=metadata,
            )
        )
        return True

    # 1. Raw Telegram bot tokens (immediately masked into hash-only IOCRecord).
    for m in _EXTRACT_TG_TOKEN_RE.finditer(text):
        validated = validate_ioc(IOCType.TELEGRAM_BOT_HASH, m.group(0), execution_mode=mode)
        if validated is not None:
            _add(validated)
            claimed_spans.append(m.span())

    # 2. URLs (also inspect host for Firebase DB).
    for m in _EXTRACT_URL_RE.finditer(text):
        raw_url = m.group(0).rstrip(".,;:")
        validated = validate_ioc(IOCType.URL, raw_url, execution_mode=mode)
        if validated is not None:
            _add(validated)
            claimed_spans.append((m.start(), m.start() + len(raw_url)))
            fb_validated = validate_ioc(IOCType.FIREBASE_DB, raw_url, execution_mode=mode)
            if fb_validated is not None:
                _add(fb_validated)

    # 3. Bare Firebase DB hosts.
    for m in _EXTRACT_FIREBASE_RE.finditer(text):
        if _overlaps(m.span(), claimed_spans):
            continue
        validated = validate_ioc(IOCType.FIREBASE_DB, m.group(1), execution_mode=mode)
        if validated is not None:
            _add(validated)
            claimed_spans.append(m.span())

    # 4. Analytics IDs.
    for m in _EXTRACT_ANALYTICS_RE.finditer(text):
        if _overlaps(m.span(), claimed_spans):
            continue
        validated = validate_ioc(IOCType.ANALYTICS_ID, m.group(0), execution_mode=mode)
        if validated is not None:
            _add(validated)
            claimed_spans.append(m.span())

    # 5. Emails (recorded so UPI extraction skips email addresses).
    for m in _EXTRACT_EMAIL_RE.finditer(text):
        if _overlaps(m.span(), claimed_spans):
            continue
        email_spans.append(m.span())
        validated = validate_ioc(IOCType.EMAIL, m.group(0), execution_mode=mode)
        if validated is not None:
            _add(validated)
            claimed_spans.append(m.span())

    # 6. UPI VPAs (filter obvious random 2-char binary noise during passive text extraction).
    for m in _EXTRACT_UPI_RE.finditer(text):
        if _overlaps(m.span(), claimed_spans) or _overlaps(m.span(), email_spans):
            continue
        candidate = m.group(0)
        local, handle = candidate.lower().split("@", 1)
        if len(local) < 3 or len(handle) < 3 or not handle.isalpha():
            continue
        validated = validate_ioc(IOCType.UPI_ID, candidate, execution_mode=mode)
        if validated is not None:
            _add(validated)
            claimed_spans.append(m.span())

    # 7. Indian phone numbers (normalized to E.164).
    for m in _EXTRACT_IN_PHONE_RE.finditer(text):
        if _overlaps(m.span(), claimed_spans):
            continue
        validated = validate_ioc(IOCType.PHONE, m.group(0), execution_mode=mode)
        if validated is not None:
            _add(validated)
            claimed_spans.append(m.span())

    # 8. 12-digit UTR numbers.
    for m in _EXTRACT_UTR_RE.finditer(text):
        if _overlaps(m.span(), claimed_spans):
            continue
        validated = validate_ioc(IOCType.UTR_NUMBER, m.group(0), execution_mode=mode)
        if validated is not None:
            _add(validated)
            claimed_spans.append(m.span())

    # 9. Bank accounts (IFSC:ACCT_OR_HASH).
    for m in _EXTRACT_BANK_RE.finditer(text):
        if _overlaps(m.span(), claimed_spans):
            continue
        validated = validate_ioc(IOCType.BANK_ACCOUNT, m.group(0), execution_mode=mode)
        if validated is not None:
            _add(validated)
            claimed_spans.append(m.span())

    # 10. Crypto wallets (ETH, BTC, TRC-20 live + demo-gated synthetic).
    for m in _EXTRACT_ETH_RE.finditer(text):
        if not _overlaps(m.span(), claimed_spans):
            _add(validate_ioc(IOCType.CRYPTO_ETH, m.group(0), execution_mode=mode))
            claimed_spans.append(m.span())
    for m in _EXTRACT_BTC_RE.finditer(text):
        if not _overlaps(m.span(), claimed_spans):
            validated = validate_ioc(IOCType.CRYPTO_BTC, m.group(0), execution_mode=mode)
            if validated is not None:
                _add(validated)
                claimed_spans.append(m.span())
    for m in _EXTRACT_TRC20_LIVE_RE.finditer(text):
        if not _overlaps(m.span(), claimed_spans):
            validated = validate_ioc(IOCType.CRYPTO_TRC20, m.group(0), execution_mode=mode)
            if validated is not None:
                _add(validated)
                claimed_spans.append(m.span())
    if mode == ExecutionMode.DEMO:
        for m in _EXTRACT_TRC20_DEMO_RE.finditer(text):
            if not _overlaps(m.span(), claimed_spans):
                validated = validate_ioc(IOCType.CRYPTO_TRC20, m.group(0), execution_mode=mode)
                if validated is not None:
                    _add(validated)
                    claimed_spans.append(m.span())

    # 11. Developer build paths.
    for m in _EXTRACT_BUILD_PATH_RE.finditer(text):
        if _overlaps(m.span(), claimed_spans):
            continue
        validated = validate_ioc(IOCType.DEV_BUILD_PATH, m.group(0), execution_mode=mode)
        if validated is not None:
            _add(validated)
            claimed_spans.append(m.span())

    # 12. Telegram chat IDs.
    for m in _EXTRACT_TG_CHAT_RE.finditer(text):
        span = m.span(1)
        if _overlaps(span, claimed_spans):
            continue
        validated = validate_ioc(IOCType.TELEGRAM_CHAT_ID, m.group(1), execution_mode=mode)
        if validated is not None:
            _add(validated)
            claimed_spans.append(span)

    return records
