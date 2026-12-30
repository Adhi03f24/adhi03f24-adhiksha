"""Deterministic secret & credential redaction with SHA-256 correlation hashing."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class RedactionMatch:
    kind: str
    masked_value: str
    sha256_hash: str


# Patterns ordered from most-specific to generic credential formats.
_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "telegram_bot_token",
        re.compile(r"\b(?:bot)?(\d{6,12}:[A-Za-z0-9_-]{20,64})\b"),
    ),
    (
        "freeai_api_key",
        re.compile(r"\b(fai_[A-Za-z0-9_\-]{20,})\b"),
    ),
    (
        "google_api_key",
        re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"),
    ),
    (
        "openai_or_anthropic_key",
        re.compile(r"\b(sk-(?:ant-)?[A-Za-z0-9_\-]{20,})\b"),
    ),
    (
        "github_token",
        re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    (
        "aws_access_key",
        re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
    ),
    (
        "shodan_or_censys_kv_secret",
        re.compile(
            r"(?i)\b(shodan[_-]?api[_-]?key|censys[_-]?api[_-]?(?:id|secret))['\"]?\s*[:=]\s*['\"]?([A-Za-z0-9\-._]{16,})['\"]?"
        ),
    ),
    (
        "bearer_token",
        re.compile(r"(?i)\bBearer\s+([A-Za-z0-9\-._~+/]{20,}=*)"),
    ),
    (
        "generic_kv_secret",
        re.compile(
            r"(?i)\b(api[_-]?key|secret|password|token|authorization)['\"]?\s*[:=]\s*['\"]?([A-Za-z0-9\-._~+/]{16,})['\"]?"
        ),
    ),
]


def hash_secret(raw_value: str) -> str:
    """Return canonical lowercase SHA-256 hex digest for cross-case correlation."""
    return hashlib.sha256(raw_value.encode("utf-8")).hexdigest()


def mask_token(raw_value: str, prefix_len: int = 5, suffix_len: int = 4) -> str:
    """Mask a secret while keeping short non-sensitive hints for investigator readability."""
    if not raw_value:
        return ""
    if len(raw_value) <= prefix_len + suffix_len:
        return "*" * len(raw_value)
    return f"{raw_value[:prefix_len]}***{raw_value[-suffix_len:]}"


def mask_telegram_token(raw_token: str) -> tuple[str, str]:
    """Mask a Telegram bot token (preserving optional bot ID prefix) and return (masked, sha256)."""
    clean = raw_token.strip()
    if clean.startswith("bot"):
        clean = clean[3:]
    digest = hash_secret(clean)
    if ":" in clean:
        bot_id, secret_part = clean.split(":", 1)
        masked_id = f"{bot_id[:4]}***" if len(bot_id) > 4 else "***"
        masked_secret = mask_token(secret_part, prefix_len=4, suffix_len=3)
        return f"bot{masked_id}:{masked_secret}", digest
    return f"bot{mask_token(clean, prefix_len=4, suffix_len=3)}", digest


def redact_secrets(text: str) -> tuple[str, list[RedactionMatch]]:
    """Replace sensitive credentials in text with masked tokens and record SHA-256 hashes."""
    if not text:
        return text, []

    matches: list[RedactionMatch] = []
    redacted = text

    for kind, pattern in _SECRET_PATTERNS:
        def _replacer(match: re.Match[str], _kind: str = kind) -> str:
            if _kind == "telegram_bot_token":
                raw = match.group(1)
                masked, digest = mask_telegram_token(raw)
                matches.append(RedactionMatch(kind=_kind, masked_value=masked, sha256_hash=digest))
                return f"{masked}[sha256:{digest[:12]}]"
            if _kind in {"generic_kv_secret", "shodan_or_censys_kv_secret"}:
                key_name, secret_val = match.group(1), match.group(2)
                digest = hash_secret(secret_val)
                masked = mask_token(secret_val, prefix_len=3, suffix_len=3)
                matches.append(RedactionMatch(kind=_kind, masked_value=masked, sha256_hash=digest))
                return f"{key_name}={masked}[sha256:{digest[:12]}]"
            if _kind == "bearer_token":
                secret_val = match.group(1)
                digest = hash_secret(secret_val)
                masked = mask_token(secret_val, prefix_len=3, suffix_len=3)
                matches.append(RedactionMatch(kind=_kind, masked_value=masked, sha256_hash=digest))
                return f"Bearer {masked}[sha256:{digest[:12]}]"
            raw = match.group(1)
            digest = hash_secret(raw)
            masked = mask_token(raw, prefix_len=4, suffix_len=3)
            matches.append(RedactionMatch(kind=_kind, masked_value=masked, sha256_hash=digest))
            return f"{masked}[sha256:{digest[:12]}]"

        redacted = pattern.sub(_replacer, redacted)

    return redacted, matches


_SENSITIVE_KEY_NAMES = {
    "api_key",
    "apikey",
    "secret",
    "password",
    "passwd",
    "token",
    "bot_token",
    "authorization",
    "gemini_api_key",
    "openai_api_key",
    "anthropic_api_key",
    "vt_api_key",
    "abuseipdb_api_key",
    "urlscan_api_key",
    "github_token",
    "etherscan_api_key",
    "trongrid_api_key",
    "shodan_api_key",
    "censys_api_id",
    "censys_api_secret",
    "vllm_api_key",
    "neo4j_password",
    "adhiksha_api_key",
    "jwt_secret_key",
    "ledger_signing_key_b64",
    "ledger_postgres_dsn",
    "local_officer_bootstrap_password",
    "redis_url",
    "access_token",
    "refresh_token",
    "ws_ticket",
    "cookie",
    "set-cookie",
    "x-api-key",
}


def redact_dict(data: Any) -> Any:
    """Recursively redact sensitive keys and credential patterns inside mappings/lists."""
    if isinstance(data, dict):
        sanitized: dict[str, Any] = {}
        for k, v in data.items():
            key_lower = str(k).lower()
            if key_lower in _SENSITIVE_KEY_NAMES and isinstance(v, str) and v:
                digest = hash_secret(v)
                sanitized[k] = f"{mask_token(v, 3, 2)}[sha256:{digest[:12]}]"
            else:
                sanitized[k] = redact_dict(v)
        return sanitized
    if isinstance(data, list):
        return [redact_dict(item) for item in data]
    if isinstance(data, tuple):
        return tuple(redact_dict(item) for item in data)
    if isinstance(data, str):
        cleaned, _ = redact_secrets(data)
        return cleaned
    return data
