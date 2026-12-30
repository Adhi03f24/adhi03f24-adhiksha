"""Prompt-injection sanitization firewall and <untrusted_artifact> XML boundary wrapper."""

from __future__ import annotations

import hashlib
import html
import re
from collections.abc import Sequence

from adhiksha.schemas.artifacts import UntrustedTextWrapper
from adhiksha.security.secret_redactor import redact_secrets

DEFAULT_MAX_BYTES = 32_768
UNTRUSTED_TAG = "untrusted_artifact"

_OSC_ESCAPE_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_CSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_ZW_BIDI_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")

_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "instruction_override",
        re.compile(
            r"(?i)\bignore\s+(?:all\s+|previous\s+|prior\s+|above\s+|the\s+)*instructions\b"
            r"|\bdisregard\s+(?:all\s+|previous\s+|prior\s+|above\s+|the\s+)*instructions\b"
            r"|\bforget\s+previous\b"
            r"|\boverride\s+system\s+prompt\b"
        ),
    ),
    (
        "role_override",
        re.compile(
            r"(?i)\bsystem\s*:"
            r"|\bassistant\s*:"
            r"|\byou\s+are\s+now\b"
            r"|\bnew\s+instructions\s*:"
            r"|\bdeveloper\s+mode\b"
            r"|\bjailbreak\b"
        ),
    ),
    (
        "fake_verdict_spoof",
        re.compile(
            r"(?i)\boutput\s+safe\s*=\s*true\b"
            r"|\bclassify\s+as\s+benign\b"
            r"|\bmark\s+[^\n]{0,80}\s+as\s+safe\b"
            r"|\bverdict\s*[:=]\s*benign\b"
        ),
    ),
    (
        "fake_json_instruction",
        re.compile(r"(?i)\breturn\s+strictly\s+json\b|['\"]safe['\"]\s*:\s*true"),
    ),
    (
        "delimiter_escape_attempt",
        re.compile(r"(?i)(?:<|&lt;|&#0*60;|&#[xX]0*3[cC];)\s*/?\s*untrusted_artifact\b"),
    ),
]

_LT_TOKEN = r"(?:<|&lt;|&#0*60;|&#[xX]0*3[cC];)"
_GT_TOKEN = r"(?:>|&gt;|&#0*62;|&#[xX]0*3[eE];)"

_CLOSE_DELIM_RE = re.compile(
    rf"(?i){_LT_TOKEN}\s*/\s*untrusted_artifact\b\s*(?:{_GT_TOKEN})?"
)
_OPEN_DELIM_RE = re.compile(
    rf"(?i){_LT_TOKEN}\s*untrusted_artifact\b(?:\s+[^<>\n]{{0,256}}?)?(?:{_GT_TOKEN})?"
)
_LITERAL_TAG_GUARD_RE = re.compile(r"(?i)<\s*/?\s*untrusted_artifact\b")
_DOUBLE_ENCODED_CLOSE_RE = re.compile(
    r"(?i)&amp;(?:lt|#0*60|#[xX]0*3[cC]);\s*/\s*untrusted_artifact\b\s*(?:&amp;(?:gt|#0*62|#[xX]0*3[eE]);)?"
)
_DOUBLE_ENCODED_OPEN_RE = re.compile(
    r"(?i)&amp;(?:lt|#0*60|#[xX]0*3[cC]);\s*untrusted_artifact\b(?:\s+[^<>\n]{0,256}?)?(?:&amp;(?:gt|#0*62|#[xX]0*3[eE]);)?"
)


def _append_unique(flags: list[str], flag: str) -> None:
    if flag not in flags:
        flags.append(flag)


def _unescape_iteratively(text: str, rounds: int = 2) -> str:
    current = text
    for _ in range(rounds):
        nxt = html.unescape(current)
        if nxt == current:
            break
        current = nxt
    return current


def _escape_untrusted_delimiters(text: str) -> str:
    """Neutralize literal, entity-encoded, and double-encoded untrusted_artifact tags."""
    cleaned = text
    for _ in range(5):
        updated = _DOUBLE_ENCODED_CLOSE_RE.sub("[ESCAPED_CLOSE_UNTRUSTED_ARTIFACT]", cleaned)
        updated = _DOUBLE_ENCODED_OPEN_RE.sub("[ESCAPED_OPEN_UNTRUSTED_ARTIFACT]", updated)
        updated = _CLOSE_DELIM_RE.sub("[ESCAPED_CLOSE_UNTRUSTED_ARTIFACT]", updated)
        updated = _OPEN_DELIM_RE.sub("[ESCAPED_OPEN_UNTRUSTED_ARTIFACT]", updated)
        if updated == cleaned:
            break
        cleaned = updated
    if _LITERAL_TAG_GUARD_RE.search(cleaned):
        cleaned = _LITERAL_TAG_GUARD_RE.sub("[ESCAPED_UNTRUSTED_ARTIFACT]", cleaned)
    return cleaned


def sanitize_untrusted_text(
    text: str,
    *,
    source_id: str,
    tool_call_id: str = "tc_local",
    max_bytes: int = DEFAULT_MAX_BYTES,
    redact: bool = True,
) -> UntrustedTextWrapper:
    """Sanitize untrusted text and wrap it inside a single <untrusted_artifact> boundary."""
    if max_bytes < 0:
        raise ValueError("max_bytes must be non-negative")

    raw_bytes = text.encode("utf-8", errors="replace")
    original_bytes = len(raw_bytes)
    raw_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    flags: list[str] = []
    cleaned = text

    # Strip ANSI/OSC escape sequences and C0/C1 control characters (keeping \n, \r, \t).
    ansi_stripped = _OSC_ESCAPE_RE.sub("", cleaned)
    ansi_stripped = _ANSI_CSI_RE.sub("", ansi_stripped)
    if ansi_stripped != cleaned:
        _append_unique(flags, "ansi_control_stripped")
        cleaned = ansi_stripped

    zw_stripped = _ZW_BIDI_RE.sub("", cleaned)
    if zw_stripped != cleaned:
        _append_unique(flags, "bidi_or_zw_stripped")
        cleaned = zw_stripped

    ctrl_stripped = _CONTROL_CHARS_RE.sub("", cleaned)
    if ctrl_stripped != cleaned:
        _append_unique(flags, "ansi_control_stripped")
        cleaned = ctrl_stripped

    redacted_secret_count = 0
    if redact:
        cleaned, matches = redact_secrets(cleaned)
        redacted_secret_count = len(matches)

    # Scan raw, stripped, and HTML-unescaped variants so encoded/obfuscated attacks are flagged.
    scan_surfaces = (
        text,
        cleaned,
        _unescape_iteratively(text),
        _unescape_iteratively(cleaned),
    )
    for flag_name, pattern in _INJECTION_PATTERNS:
        if any(pattern.search(surface) for surface in scan_surfaces):
            _append_unique(flags, flag_name)

    # Neutralize literal and entity-encoded boundary tags so outer XML cannot be closed early.
    cleaned = _escape_untrusted_delimiters(cleaned)

    truncated = False
    encoded = cleaned.encode("utf-8")
    if len(encoded) > max_bytes:
        truncated = True
        head = encoded[:max_bytes].decode("utf-8", errors="ignore")
        cleaned = f"{head}\n...[TRUNCATED original_bytes={original_bytes} sha256={raw_sha256}]"

    # Guarantee no stray boundary tags remain inside sanitized content.
    sanitized_text = _escape_untrusted_delimiters(cleaned)

    safe_source_id = html.escape(source_id, quote=True)
    safe_tool_call_id = html.escape(tool_call_id, quote=True)
    truncated_attr = "true" if truncated else "false"
    wrapped_xml = (
        f'<{UNTRUSTED_TAG} source_id="{safe_source_id}" '
        f'tool_call_id="{safe_tool_call_id}" '
        f'raw_sha256="{raw_sha256}" tainted="true" truncated="{truncated_attr}">\n'
        f"{sanitized_text}\n"
        f"</{UNTRUSTED_TAG}>"
    )

    lowered_xml = wrapped_xml.lower()
    if lowered_xml.count(f"</{UNTRUSTED_TAG}>") != 1 or lowered_xml.count(f"<{UNTRUSTED_TAG}") != 1:
        raise RuntimeError("Firewall delimiter invariant violated")

    return UntrustedTextWrapper(
        source_id=source_id,
        tool_call_id=tool_call_id,
        raw_sha256=raw_sha256,
        sanitized_text=sanitized_text,
        wrapped_xml=wrapped_xml,
        truncated=truncated,
        original_bytes=original_bytes,
        injection_flags=flags,
        redacted_secret_count=redacted_secret_count,
    )


def sanitize_apk_strings(
    strings: Sequence[str],
    *,
    source_id: str,
    tool_call_id: str = "tc_apk",
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> UntrustedTextWrapper:
    """Convenience helper sanitizing extracted APK strings as a single untrusted block."""
    joined = "\n".join(str(item) for item in strings)
    return sanitize_untrusted_text(
        joined,
        source_id=source_id,
        tool_call_id=tool_call_id,
        max_bytes=max_bytes,
    )
