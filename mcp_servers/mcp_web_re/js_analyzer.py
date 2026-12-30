"""Pure static JavaScript bundle analyzer (NEVER calls eval/exec)."""

from __future__ import annotations

import base64
import binascii
import hashlib
import math
import re
from collections import Counter
from typing import Any

from adhiksha.security.secret_redactor import mask_telegram_token, redact_secrets

DEFAULT_MAX_BYTES_PER_SCRIPT = 524_288
_MAX_ATOB_LITERAL_BYTES = 65_536

_ATOB_LITERAL_RE = re.compile(
    r"""\batob\s*\(\s*(["'`])([A-Za-z0-9+/=\s_-]{4,})\1\s*\)"""
)
_OBFUSCATION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("atob", re.compile(r"\batob\s*\(")),
    ("btoa", re.compile(r"\bbtoa\s*\(")),
    ("eval", re.compile(r"\beval\s*\(")),
    ("Function", re.compile(r"\b(?:new\s+)?Function\s*\(")),
    ("fromCharCode", re.compile(r"String\.fromCharCode\s*\(")),
    ("hex_escapes", re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")),
    ("unicode_escapes", re.compile(r"(?:\\u[0-9a-fA-F]{4}){4,}")),
    ("setTimeout_string", re.compile(r"""\bsetTimeout\s*\(\s*["']""")),
    ("document_write", re.compile(r"\bdocument\.write\s*\(")),
    ("unescape", re.compile(r"\bunescape\s*\(")),
]

_URL_RE = re.compile(r"""https?://[^\s"'<>`|)\\]+""", re.IGNORECASE)
_FIREBASE_URL_RE = re.compile(
    r"""https?://[a-z0-9.-]*(?:firebaseio\.com|firebasedatabase\.app|-default-rtdb\.invalid)[^\s"'<>`|)\\]*""",
    re.IGNORECASE,
)
_FIREBASE_HOST_RE = re.compile(
    r"\b([a-z0-9][a-z0-9-]*(?:-default-rtdb\.invalid|\.firebaseio\.com|\.firebasedatabase\.app))\b",
    re.IGNORECASE,
)
_TELEGRAM_TOKEN_RE = re.compile(r"\b(?:bot)?(\d{6,12}:[A-Za-z0-9_-]{20,64})\b")
_GA4_RE = re.compile(r"\bG-[A-Z0-9]{6,14}\b")
_UA_RE = re.compile(r"\bUA-\d{4,10}-\d{1,4}\b")
_GTM_RE = re.compile(r"\bGTM-[A-Z0-9]{4,10}\b")
_FB_PIXEL_RE = re.compile(r"""\bfbq\s*\(\s*["']init["']\s*,\s*["'](\d{10,20})["']""")

_VAR_STRING_ASSIGN_RE = re.compile(
    r"""\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(["'])((?:https?://|/)[^"'\\]{1,256})\2"""
)
_EXFIL_CALL_LITERAL_RE = re.compile(
    r"""\b(?:fetch|sendBeacon|axios\.(?:post|put|get))\s*\(\s*(["'])((?:https?://|/)[^"'\\]{1,256})\1"""
)
_EXFIL_CALL_IDENT_RE = re.compile(
    r"""\b(?:fetch|sendBeacon|axios\.(?:post|put|get))\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\b"""
)
_XHR_OPEN_LITERAL_RE = re.compile(
    r"""\.open\s*\(\s*["'][A-Z]+["']\s*,\s*(["'])((?:https?://|/)[^"'\\]{1,256})\1""",
    re.IGNORECASE,
)
_XHR_OPEN_IDENT_RE = re.compile(
    r"""\.open\s*\(\s*["'][A-Z]+["']\s*,\s*([A-Za-z_$][A-Za-z0-9_$]*)\b""",
    re.IGNORECASE,
)
_ACTION_ASSIGN_RE = re.compile(
    r"""\.action\s*=\s*(["'])((?:https?://|/)[^"'\\]{1,256})\1"""
)
_HTML_FORM_ACTION_RE = re.compile(
    r"""<form\b[^>]*\baction\s*=\s*(["'])([^"']{1,256})\1""",
    re.IGNORECASE,
)
_SUSPICIOUS_PATH_RE = re.compile(
    r"""(["'])(/(?:api|exfil|submit|collect|steal|otp|kyc|webhook|gate|log)[A-Za-z0-9/_-]{0,120})\1""",
    re.IGNORECASE,
)


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return round(entropy, 4)


def _is_mostly_printable(text: str) -> bool:
    if not text:
        return False
    printable = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t")
    return (printable / len(text)) >= 0.85


def _decode_atob_literals(content: str, max_bytes: int) -> list[str]:
    """Statically decode base64 string literals passed to atob() at depth 1."""
    decoded_items: list[str] = []
    limit = min(max_bytes, _MAX_ATOB_LITERAL_BYTES)
    total_decoded = 0
    for match in _ATOB_LITERAL_RE.finditer(content):
        if total_decoded >= limit:
            break
        raw_b64 = re.sub(r"\s+", "", match.group(2))
        if len(raw_b64) > limit:
            raw_b64 = raw_b64[:limit]
        padded = raw_b64 + ("=" * ((4 - len(raw_b64) % 4) % 4))
        try:
            if "-" in padded or "_" in padded:
                raw_decoded = base64.urlsafe_b64decode(padded.encode("ascii"))
            else:
                raw_decoded = base64.b64decode(padded.encode("ascii"), validate=True)
        except (binascii.Error, ValueError):
            continue
        if not raw_decoded:
            continue
        bounded = raw_decoded[: limit - total_decoded]
        text = bounded.decode("utf-8", errors="replace")
        if _is_mostly_printable(text):
            decoded_items.append(text)
            total_decoded += len(bounded)
    return decoded_items


def _clean_url(url: str) -> str:
    return url.rstrip(".,;:)]}>")


def _extract_single_script(script: dict[str, str], max_bytes_per_script: int) -> dict[str, Any]:
    script_url = str(script.get("script_url") or script.get("url") or "inline")
    raw_content = str(script.get("content") or script.get("code") or "")
    raw_bytes = raw_content.encode("utf-8", errors="replace")
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()

    truncated = False
    if len(raw_bytes) > max_bytes_per_script:
        truncated = True
        bounded_bytes = raw_bytes[:max_bytes_per_script]
        content = bounded_bytes.decode("utf-8", errors="ignore")
    else:
        bounded_bytes = raw_bytes
        content = raw_content

    entropy_score = _shannon_entropy(bounded_bytes)

    obfuscation_markers: list[str] = []
    for marker_name, pattern in _OBFUSCATION_PATTERNS:
        if pattern.search(content):
            obfuscation_markers.append(marker_name)

    decoded_literals = _decode_atob_literals(content, max_bytes_per_script)
    if decoded_literals and "base64_blob" not in obfuscation_markers:
        obfuscation_markers.append("base64_blob")
    if len(bounded_bytes) >= 128 and entropy_score >= 5.5:
        obfuscation_markers.append("high_entropy")

    # Depth-1 static corpus combining raw script and decoded atob() string literals.
    corpus = content if not decoded_literals else f"{content}\n" + "\n".join(decoded_literals)

    # Extract Telegram bot tokens first and immediately mask (NEVER return raw tokens).
    telegram_bots: list[dict[str, str]] = []
    seen_tg_hashes: set[str] = set()
    for tg_match in _TELEGRAM_TOKEN_RE.finditer(corpus):
        raw_token = tg_match.group(1)
        masked, token_sha256 = mask_telegram_token(raw_token)
        if token_sha256 not in seen_tg_hashes:
            seen_tg_hashes.add(token_sha256)
            telegram_bots.append({"masked": masked, "token_sha256": token_sha256})

    # Extract Firebase references.
    firebase_refs_set: set[str] = set()
    for fb_match in _FIREBASE_URL_RE.finditer(corpus):
        firebase_refs_set.add(_clean_url(fb_match.group(0)))
    for fb_host_match in _FIREBASE_HOST_RE.finditer(corpus):
        host = fb_host_match.group(1).lower()
        if not any(host in ref.lower() for ref in firebase_refs_set):
            firebase_refs_set.add(host)
    firebase_refs = sorted(firebase_refs_set)

    # Extract Analytics / Tracker IDs (GA4, UA, GTM, FB Pixel).
    analytics_set: set[str] = set()
    analytics_set.update(_GA4_RE.findall(corpus))
    analytics_set.update(_UA_RE.findall(corpus))
    analytics_set.update(_GTM_RE.findall(corpus))
    analytics_set.update(f"FB-{pix}" for pix in _FB_PIXEL_RE.findall(corpus))
    analytics_ids = sorted(analytics_set)

    # Build static single-assignment variable map for resolving fetch(_endpoint, ...).
    var_targets: dict[str, str] = {}
    for var_match in _VAR_STRING_ASSIGN_RE.finditer(corpus):
        var_targets[var_match.group(1)] = _clean_url(var_match.group(3))

    exfil_targets_set: set[str] = set()
    for pat in (_EXFIL_CALL_LITERAL_RE, _XHR_OPEN_LITERAL_RE, _ACTION_ASSIGN_RE, _HTML_FORM_ACTION_RE):
        for match in pat.finditer(corpus):
            target = _clean_url(match.group(2))
            if target:
                exfil_targets_set.add(redact_secrets(target)[0])
    for ident_pat in (_EXFIL_CALL_IDENT_RE, _XHR_OPEN_IDENT_RE):
        for match in ident_pat.finditer(corpus):
            ident = match.group(1)
            resolved = var_targets.get(ident)
            if resolved:
                exfil_targets_set.add(redact_secrets(resolved)[0])
    for path_match in _SUSPICIOUS_PATH_RE.finditer(corpus):
        exfil_targets_set.add(redact_secrets(path_match.group(2))[0])
    form_exfil_targets = sorted(exfil_targets_set)

    # Extract all endpoints (full URLs + resolved exfil paths), redacting any embedded secrets.
    endpoints_set: set[str] = set()
    for url_match in _URL_RE.finditer(corpus):
        cleaned = _clean_url(url_match.group(0))
        if cleaned:
            endpoints_set.add(redact_secrets(cleaned)[0])
    endpoints_set.update(form_exfil_targets)
    endpoints_set.update(firebase_refs)
    extracted_endpoints = sorted(endpoints_set)

    return {
        "script_url": redact_secrets(script_url)[0],
        "sha256": sha256_hex,
        "byte_length": len(raw_bytes),
        "truncated": truncated,
        "entropy_score": entropy_score,
        "obfuscation_markers": sorted(set(obfuscation_markers)),
        "decoded_atob_count": len(decoded_literals),
        "extracted_endpoints": extracted_endpoints,
        "telegram_bots": telegram_bots,
        "firebase_refs": firebase_refs,
        "analytics_ids": analytics_ids,
        "form_exfil_targets": form_exfil_targets,
    }


def analyze_js_bundles(
    scripts: list[dict[str, str]],
    max_bytes_per_script: int = DEFAULT_MAX_BYTES_PER_SCRIPT,
) -> dict[str, Any]:
    """Perform pure static heuristic analysis across JavaScript bundles without executing code."""
    if max_bytes_per_script <= 0:
        raise ValueError("max_bytes_per_script must be positive")
    findings = [_extract_single_script(script, max_bytes_per_script) for script in scripts]
    unique_tg = {
        bot["token_sha256"]
        for finding in findings
        for bot in finding["telegram_bots"]
    }
    unique_fb = {ref for finding in findings for ref in finding["firebase_refs"]}
    unique_analytics = {aid for finding in findings for aid in finding["analytics_ids"]}
    return {
        "findings": findings,
        "scripts_analyzed": len(findings),
        "total_telegram_bots": len(unique_tg),
        "total_firebase_refs": len(unique_fb),
        "total_analytics_ids": len(unique_analytics),
    }
