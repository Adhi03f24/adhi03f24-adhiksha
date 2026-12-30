"""Strictly gated, read-only passive Telegram Bot API `getMe` inspection tool."""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Final

import httpx

from adhiksha.ledger.vault import EvidenceVault
from adhiksha.schemas.enums import ExecutionMode, ProviderMode
from adhiksha.security.secret_redactor import hash_secret
from adhiksha.security.ssrf_guard import DnsResolver, SSRFBlockedError, validate_url_ssrf
from mcp_servers.common.envelope import (
    ToolEnvelope,
    build_envelope,
    error_envelope,
    load_demo_dataset,
)
from mcp_servers.mcp_osint_free.domain_ip_tools import parse_execution_mode, scrub_exact

# HARD SAFETY INVARIANT: never permit sendMessage, getUpdates, deleteWebhook, or any mutating method.
ALLOWED_TELEGRAM_METHODS: Final[frozenset[str]] = frozenset({"getMe"})

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def _build_telegram_api_url(raw_token: str, method: str) -> str:
    if method not in ALLOWED_TELEGRAM_METHODS:
        raise ValueError(f"Disallowed Telegram API method '{method}'; only {sorted(ALLOWED_TELEGRAM_METHODS)} permitted")
    clean = raw_token.strip()
    if clean.startswith("bot"):
        clean = clean[3:]
    return f"https://api.telegram.org/bot{clean}/{method}"


def _scrub_token(text: str, raw_token: str | None) -> str:
    secrets = (raw_token,) if raw_token else ()
    return scrub_exact(text, secrets, placeholder="[REDACTED_TELEGRAM_TOKEN]")


def _is_flag_enabled(raw: str) -> bool:
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _disabled_payload(check_mode: str = "gated_disabled") -> dict[str, object]:
    return {
        "bot_id_numeric": None,
        "username": None,
        "first_name": None,
        "can_join_groups": None,
        "check_mode": check_mode,
    }


async def telegram_bot_inspect(
    token_sha256: str,
    vault_token_ref: str | None = None,
    execution_mode: str = "demo",
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    ssrf_resolver: DnsResolver | None = None,
    vault_dir: Path | None = None,
    enable_live_check: bool | None = None,
) -> ToolEnvelope:
    """Passively inspect a Telegram bot via read-only `getMe` (gated behind env flag in live mode)."""
    started = time.monotonic()
    tool_name = "osint_telegram_bot_inspect"
    mode = parse_execution_mode(execution_mode)
    if mode is None:
        return error_envelope(
            tool_name=tool_name,
            error_code="INVALID_EXECUTION_MODE",
            message=f"Unsupported execution_mode: {execution_mode}",
            provider_mode=ProviderMode.UNCONFIGURED,
            started_at=started,
            tainted=True,
            data=_disabled_payload(),
        )

    cleaned_hash = (token_sha256 or "").strip().lower()
    if not _SHA256_RE.fullmatch(cleaned_hash):
        return error_envelope(
            tool_name=tool_name,
            error_code="INVALID_TOKEN_HASH",
            message="token_sha256 must be a 64-character hexadecimal SHA-256 digest",
            provider_mode=ProviderMode.DEMO_FIXTURE if mode == ExecutionMode.DEMO else ProviderMode.UNCONFIGURED,
            started_at=started,
            tainted=True,
            data=_disabled_payload(),
        )

    if mode == ExecutionMode.DEMO:
        dataset = load_demo_dataset()
        tg_map = dataset.get("telegram_passive", {})
        entry = tg_map.get("default") if isinstance(tg_map, dict) else None
        if isinstance(entry, dict):
            data = dict(entry)
            data["check_mode"] = "demo_fixture"
            return build_envelope(
                tool_name=tool_name,
                data=data,
                provider_mode=ProviderMode.DEMO_FIXTURE,
                tainted=True,
                started_at=started,
            )
        return build_envelope(
            tool_name=tool_name,
            data={
                "bot_id_numeric": "990000101",
                "username": "demo_utility_alert_bot",
                "first_name": "Demo KYC Alerts Bot",
                "can_join_groups": True,
                "check_mode": "demo_fixture",
            },
            provider_mode=ProviderMode.MOCK,
            tainted=True,
            started_at=started,
            warnings=["telegram_passive.default absent in dataset; returned synthetic MOCK record"],
        )

    # Live mode requires explicit opt-in flag.
    live_enabled = (
        enable_live_check
        if enable_live_check is not None
        else _is_flag_enabled(os.getenv("ENABLE_LIVE_TELEGRAM_PASSIVE_CHECK", "false"))
    )
    if not live_enabled:
        return build_envelope(
            tool_name=tool_name,
            data=_disabled_payload("gated_disabled"),
            provider_mode=ProviderMode.UNCONFIGURED,
            tainted=True,
            started_at=started,
            warnings=[
                "Live passive Telegram getMe check is disabled (ENABLE_LIVE_TELEGRAM_PASSIVE_CHECK=false); zero outbound HTTP performed"
            ],
        )

    if not vault_token_ref or not vault_token_ref.strip():
        return error_envelope(
            tool_name=tool_name,
            error_code="MISSING_VAULT_TOKEN_REF",
            message="vault_token_ref is required when ENABLE_LIVE_TELEGRAM_PASSIVE_CHECK=true",
            provider_mode=ProviderMode.UNCONFIGURED,
            started_at=started,
            tainted=True,
            data=_disabled_payload("gated_disabled"),
        )

    resolved_vault_dir = vault_dir or (Path(os.getenv("STORAGE_ROOT", "./storage")) / "vault")
    try:
        vault = EvidenceVault(resolved_vault_dir)
        token_path = vault.resolve_safe(vault_token_ref.strip())
        raw_file_token = token_path.read_text(encoding="utf-8").strip()
    except (ValueError, FileNotFoundError, OSError, UnicodeDecodeError) as exc:
        return error_envelope(
            tool_name=tool_name,
            error_code="VAULT_REF_INVALID",
            message=f"Failed to resolve vault_token_ref safely: {type(exc).__name__}",
            provider_mode=ProviderMode.UNCONFIGURED,
            started_at=started,
            tainted=True,
            data=_disabled_payload("gated_disabled"),
        )

    clean_token = raw_file_token[3:] if raw_file_token.startswith("bot") else raw_file_token
    if not clean_token:
        return error_envelope(
            tool_name=tool_name,
            error_code="EMPTY_VAULT_TOKEN",
            message="Vault token reference contained no token bytes",
            provider_mode=ProviderMode.UNCONFIGURED,
            started_at=started,
            tainted=True,
            data=_disabled_payload("gated_disabled"),
        )

    if hash_secret(clean_token) != cleaned_hash:
        return error_envelope(
            tool_name=tool_name,
            error_code="TOKEN_HASH_MISMATCH",
            message="Vault token SHA-256 digest does not match supplied token_sha256",
            provider_mode=ProviderMode.UNCONFIGURED,
            started_at=started,
            tainted=True,
            data=_disabled_payload("gated_disabled"),
        )

    method = "getMe"
    api_url = _build_telegram_api_url(clean_token, method)

    try:
        validate_url_ssrf(
            api_url,
            execution_mode=ExecutionMode.LIVE,
            allowed_schemes=("https",),
            resolver=ssrf_resolver,
        )
    except SSRFBlockedError as exc:
        return error_envelope(
            tool_name=tool_name,
            error_code=exc.error_code,
            message=_scrub_token(str(exc), clean_token),
            provider_mode=ProviderMode.LIVE,
            started_at=started,
            tainted=True,
            data=_disabled_payload("passive_getMe"),
        )

    try:
        async with httpx.AsyncClient(
            transport=transport,
            follow_redirects=False,
            timeout=httpx.Timeout(10.0),
        ) as client:
            response = await client.get(api_url, headers={"Accept": "application/json"})
        if response.status_code != 200:
            body_preview = _scrub_token(response.text[:240], clean_token)
            return error_envelope(
                tool_name=tool_name,
                error_code="TELEGRAM_GETME_FAILED",
                message=_scrub_token(
                    f"Telegram getMe returned HTTP {response.status_code}: {body_preview}",
                    clean_token,
                ),
                provider_mode=ProviderMode.LIVE,
                started_at=started,
                tainted=True,
                data=_disabled_payload("passive_getMe"),
            )
        payload = json.loads(response.text)
    except Exception as exc:
        return error_envelope(
            tool_name=tool_name,
            error_code="TELEGRAM_GETME_FAILED",
            message=_scrub_token(f"Telegram getMe request failed ({type(exc).__name__}): {exc}", clean_token),
            provider_mode=ProviderMode.LIVE,
            started_at=started,
            tainted=True,
            data=_disabled_payload("passive_getMe"),
        )

    if not isinstance(payload, dict) or payload.get("ok") is not True or not isinstance(payload.get("result"), dict):
        desc = _scrub_token(str(payload.get("description", "unexpected response")), clean_token) if isinstance(payload, dict) else "non-object response"
        return error_envelope(
            tool_name=tool_name,
            error_code="TELEGRAM_GETME_FAILED",
            message=f"Telegram getMe returned ok=false: {desc}",
            provider_mode=ProviderMode.LIVE,
            started_at=started,
            tainted=True,
            data=_disabled_payload("passive_getMe"),
        )

    bot_info = payload["result"]
    result_data: dict[str, object] = {
        "bot_id_numeric": str(bot_info.get("id", "")),
        "username": _scrub_token(str(bot_info.get("username", "")), clean_token) if bot_info.get("username") else None,
        "first_name": _scrub_token(str(bot_info.get("first_name", "")), clean_token) if bot_info.get("first_name") else None,
        "can_join_groups": bool(bot_info.get("can_join_groups", False)),
        "check_mode": "passive_getMe",
    }
    envelope = build_envelope(
        tool_name=tool_name,
        data=result_data,
        provider_mode=ProviderMode.LIVE,
        tainted=True,
        started_at=started,
    )
    # Final defense-in-depth guarantee that the raw token never leaves this function.
    serialized = envelope.model_dump_json()
    if clean_token in serialized or raw_file_token in serialized:
        return error_envelope(
            tool_name=tool_name,
            error_code="TELEGRAM_TOKEN_SCRUB_TRIGGERED",
            message="Sensitive token material scrubbed from Telegram getMe response",
            provider_mode=ProviderMode.LIVE,
            started_at=started,
            tainted=True,
            data=_disabled_payload("passive_getMe"),
        )
    return envelope
