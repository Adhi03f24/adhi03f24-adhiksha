"""FastMCP client manager with streamable-HTTP container RPC, demo ASGI transport, and ledger logging."""

from __future__ import annotations

import asyncio
import json
import random
import time
import uuid
from contextlib import nullcontext
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp_servers.common.envelope import ToolEnvelope
from mcp_servers.mcp_web_re.playwright_runner import web_re_overrides

from adhiksha.api.events import EventBus
from adhiksha.config import Settings
from adhiksha.ledger.base import ForensicLedger, sha256_json
from adhiksha.schemas.enums import ActorType, LedgerEventType, ProviderMode
from adhiksha.schemas.ledger import LedgerRef
from adhiksha.security.secret_redactor import redact_dict, redact_secrets

_TRANSIENT_ERROR_CODES = frozenset({"HTTP_429", "HTTP_502", "HTTP_503", "HTTP_504", "TIMEOUT"})


class ServerCircuitBreaker:
    """Per-server circuit breaker (opens after threshold consecutive transient failures)."""

    def __init__(self, *, failure_threshold: int = 5, cooldown_seconds: float = 30.0) -> None:
        self.failure_threshold = failure_threshold
        self.cooldown_seconds = cooldown_seconds
        self._failures: dict[str, int] = {}
        self._opened_until: dict[str, float] = {}

    def is_open(self, server_name: str) -> bool:
        until = self._opened_until.get(server_name)
        if until is None:
            return False
        if time.monotonic() >= until:
            # Half-open: allow next probe through.
            self._opened_until.pop(server_name, None)
            self._failures[server_name] = 0
            return False
        return True

    def record_success(self, server_name: str) -> None:
        self._failures[server_name] = 0
        self._opened_until.pop(server_name, None)

    def record_failure(self, server_name: str) -> None:
        count = self._failures.get(server_name, 0) + 1
        self._failures[server_name] = count
        if count >= self.failure_threshold:
            self._opened_until[server_name] = time.monotonic() + self.cooldown_seconds

    def state(self, server_name: str) -> str:
        return "open" if self.is_open(server_name) else "closed"


def _is_retryable_exception(exc: Exception) -> bool:
    if isinstance(exc, TimeoutError | httpx.TimeoutException | httpx.ConnectError):
        return True
    if isinstance(exc, httpx.HTTPStatusError):
        return exc.response.status_code in {429, 502, 503, 504}
    return False


def _decode_mcp_result(raw_result: Any, tool_name: str) -> ToolEnvelope:
    """Parse FastMCP call_tool return values (in-process or remote ClientSession) into ToolEnvelope."""
    if isinstance(raw_result, ToolEnvelope):
        return raw_result
    candidate: Any = raw_result
    structured = getattr(raw_result, "structuredContent", None)
    if isinstance(structured, dict):
        if "result" in structured and isinstance(structured["result"], dict):
            return ToolEnvelope.model_validate(structured["result"])
        if "tool_call_id" in structured:
            return ToolEnvelope.model_validate(structured)
    content = getattr(raw_result, "content", None)
    if isinstance(content, list) and content:
        candidate = content
    if isinstance(raw_result, tuple) and len(raw_result) == 2:
        # FastMCP structured output returns (content_blocks, structured_dict).
        candidate = raw_result[1]
    if isinstance(candidate, dict):
        return ToolEnvelope.model_validate(candidate)
    if isinstance(candidate, list) and candidate:
        first = candidate[0]
        text = getattr(first, "text", None)
        if isinstance(text, str):
            return ToolEnvelope.model_validate(json.loads(text))
    raise RuntimeError(f"Unable to decode FastMCP response for tool '{tool_name}'")


class MCPToolClient:
    """Unified dispatcher across all 4 FastMCP servers with mandatory forensic audit logging."""

    def __init__(
        self,
        *,
        settings: Settings,
        ledger: ForensicLedger,
        event_bus: EventBus,
        max_retries: int = 2,
        base_backoff_seconds: float = 0.2,
        circuit_failure_threshold: int = 5,
        circuit_cooldown_seconds: float = 30.0,
    ) -> None:
        self.settings = settings
        self.ledger = ledger
        self.event_bus = event_bus
        self.max_retries = max(0, max_retries)
        self.base_backoff_seconds = max(0.0, base_backoff_seconds)
        self._breaker = ServerCircuitBreaker(
            failure_threshold=circuit_failure_threshold,
            cooldown_seconds=circuit_cooldown_seconds,
        )
        self._servers: dict[str, Any] = {}
        self._remote_urls: dict[str, str] = {
            "mcp_apk_re": settings.mcp_apk_re_url,
            "mcp_web_re": settings.mcp_web_re_url,
            "mcp_osint_free": settings.mcp_osint_free_url,
            "mcp_govt_adapters": settings.mcp_govt_adapters_url,
        }
        if settings.mcp_transport == "in_process":
            self._init_in_process_servers()

    def circuit_states(self) -> dict[str, str]:
        """Return current circuit breaker state per configured MCP server."""
        return {name: self._breaker.state(name) for name in self._remote_urls}

    def _init_in_process_servers(self) -> None:
        from mcp_servers.mcp_apk_re.server import create_mcp_server as create_apk_server
        from mcp_servers.mcp_govt_adapters.server import mcp as govt_mcp_server
        from mcp_servers.mcp_osint_free.server import create_server as create_osint_server
        from mcp_servers.mcp_web_re.server import create_server as create_web_server

        self._servers = {
            "mcp_apk_re": create_apk_server(),
            "mcp_web_re": create_web_server(),
            "mcp_osint_free": create_osint_server(),
            "mcp_govt_adapters": govt_mcp_server,
        }

    def _translate_args_for_remote(self, arguments: dict[str, Any]) -> dict[str, Any]:
        """Rewrite host vault artifact_path values to the shared read-only mount inside MCP workers."""
        if "artifact_path" not in arguments or not isinstance(arguments["artifact_path"], str):
            return arguments
        raw_path = Path(arguments["artifact_path"]).resolve()
        vault_root = self.settings.vault_dir.resolve()
        try:
            rel = raw_path.relative_to(vault_root)
        except ValueError:
            return arguments
        translated = dict(arguments)
        mount_root = self.settings.mcp_shared_vault_mount.rstrip("/")
        translated["artifact_path"] = f"{mount_root}/{rel.as_posix()}"
        return translated

    async def _call_remote_http(
        self,
        url: str,
        tool_name: str,
        arguments: dict[str, Any],
        timeout_s: float,
    ) -> ToolEnvelope:
        timeout = httpx.Timeout(timeout_s, connect=min(10.0, timeout_s))
        async with (
            httpx.AsyncClient(timeout=timeout) as http_client,
            streamable_http_client(url, http_client=http_client) as (read, write, _),
            ClientSession(read, write) as session,
        ):
            await session.initialize()
            result = await session.call_tool(tool_name, arguments)
            return _decode_mcp_result(result, tool_name)

    def _static_core_capabilities(self) -> list[dict[str, Any]]:
        transport = self.settings.mcp_transport
        return [
            {
                "name": "mcp_apk_re",
                "server": "mcp_apk_re",
                "interface": "StaticAPKAnalyzer",
                "provider_mode": "live",
                "transport": transport,
                "configured_keys_present": [],
                "requires_legal_authority": False,
            },
            {
                "name": "mcp_web_re",
                "server": "mcp_web_re",
                "interface": "DynamicWebSandbox",
                "provider_mode": "demo_fixture" if self.settings.execution_mode == "demo" else "live",
                "transport": transport,
                "configured_keys_present": [],
                "requires_legal_authority": False,
            },
            {
                "name": "mcp_osint_free",
                "server": "mcp_osint_free",
                "interface": "PublicOSINTAdapter",
                "provider_mode": "demo_fixture" if self.settings.execution_mode == "demo" else "live",
                "transport": transport,
                "configured_keys_present": [
                    name
                    for name, secret in (
                        ("VT_API_KEY", self.settings.vt_api_key.get_secret_value()),
                        ("ABUSEIPDB_API_KEY", self.settings.abuseipdb_api_key.get_secret_value()),
                        ("URLSCAN_API_KEY", self.settings.urlscan_api_key.get_secret_value()),
                        ("GITHUB_TOKEN", self.settings.github_token.get_secret_value()),
                        ("ETHERSCAN_API_KEY", self.settings.etherscan_api_key.get_secret_value()),
                        ("TRONGRID_API_KEY", self.settings.trongrid_api_key.get_secret_value()),
                    )
                    if secret
                ],
                "requires_legal_authority": False,
            },
        ]

    def list_capabilities(self) -> list[dict[str, Any]]:
        """Return safe non-secret summary of MCP adapter capabilities."""
        out: list[dict[str, Any]] = []
        if self.settings.mcp_transport == "in_process":
            from mcp_servers.mcp_govt_adapters.server import get_registry

            reg = get_registry()
            for cap in reg.list_capabilities():
                out.append({"server": "mcp_govt_adapters", "transport": "in_process", **cap})
        else:
            out.append(
                {
                    "name": "mcp_govt_adapters",
                    "server": "mcp_govt_adapters",
                    "interface": "GovtEnterpriseAdapters",
                    "provider_mode": "demo_fixture" if self.settings.execution_mode == "demo" else "unconfigured",
                    "transport": "http",
                    "configured_keys_present": [],
                    "requires_legal_authority": True,
                }
            )
        out.extend(self._static_core_capabilities())
        return out

    async def list_capabilities_async(self) -> list[dict[str, Any]]:
        """Fetch live adapter capabilities via HTTP RPC when mcp_transport == 'http'."""
        if self.settings.mcp_transport == "in_process":
            return self.list_capabilities()

        out: list[dict[str, Any]] = []
        url = self._remote_urls["mcp_govt_adapters"]
        try:
            env = await asyncio.wait_for(
                self._call_remote_http(url, "govt_list_adapter_capabilities", {}, timeout_s=5.0),
                timeout=6.0,
            )
            adapters = env.data.get("adapters", [])
            if isinstance(adapters, list) and adapters:
                for cap in adapters:
                    if isinstance(cap, dict):
                        out.append({"server": "mcp_govt_adapters", "transport": "http", **cap})
            else:
                out.append(
                    {
                        "name": "mcp_govt_adapters",
                        "server": "mcp_govt_adapters",
                        "interface": "GovtEnterpriseAdapters",
                        "provider_mode": env.provider_mode.value,
                        "transport": "http",
                        "configured_keys_present": [],
                        "requires_legal_authority": True,
                    }
                )
        except Exception:
            out.append(
                {
                    "name": "mcp_govt_adapters",
                    "server": "mcp_govt_adapters",
                    "interface": "GovtEnterpriseAdapters",
                    "provider_mode": "unconfigured",
                    "transport": "http",
                    "configured_keys_present": [],
                    "requires_legal_authority": True,
                }
            )
        out.extend(self._static_core_capabilities())
        return out

    async def call_tool(
        self,
        server_name: str,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        case_id: str,
        agent_name: str,
        artifact_sha256: str | None = None,
        timeout_s: float | None = None,
    ) -> tuple[ToolEnvelope, LedgerRef]:
        effective_timeout = timeout_s if timeout_s is not None else self.settings.mcp_http_timeout_seconds
        safe_args = redact_dict(arguments)
        input_sha = sha256_json(
            {
                "server": server_name,
                "tool": tool_name,
                "transport": self.settings.mcp_transport,
                "args": safe_args,
            }
        )

        self.event_bus.publish(
            case_id=case_id,
            event_type="tool.started",
            agent=agent_name,
            payload={
                "server": server_name,
                "tool": tool_name,
                "transport": self.settings.mcp_transport,
                "args_preview": safe_args,
            },
        )

        if self._breaker.is_open(server_name):
            err_id = f"tc_cb_{uuid.uuid4().hex[:10]}"
            err_msg = f"Circuit breaker OPEN for MCP server '{server_name}'; skipping call during cooldown."
            envelope = ToolEnvelope(
                tool_call_id=err_id,
                tool_name=tool_name,
                provider_mode=ProviderMode.UNCONFIGURED,
                tainted=True,
                duration_ms=0,
                raw_output_sha256=sha256_json({"error": err_msg, "error_code": "CIRCUIT_OPEN"}),
                data={},
                warnings=[],
                error=err_msg,
                error_code="CIRCUIT_OPEN",
            )
        else:
            last_exc: Exception | None = None
            envelope_result: ToolEnvelope | None = None
            for attempt in range(self.max_retries + 1):
                try:
                    if self.settings.mcp_transport == "http":
                        url = self._remote_urls.get(server_name)
                        if not url:
                            raise KeyError(
                                f"No remote HTTP URL configured for MCP server '{server_name}'"
                            )
                        remote_args = self._translate_args_for_remote(arguments)
                        envelope_result = await asyncio.wait_for(
                            self._call_remote_http(
                                url, tool_name, remote_args, timeout_s=effective_timeout
                            ),
                            timeout=effective_timeout,
                        )
                    else:
                        server = self._servers[server_name]
                        # In demo mode, route local demo-phish requests cleanly via harmless ASGI transport.
                        override_ctx: Any = nullcontext()
                        if server_name == "mcp_web_re" and self.settings.execution_mode == "demo":
                            from demo_fixtures.demo_phish_server.app import app as demo_phish_app

                            override_ctx = web_re_overrides(
                                http_transport=httpx.ASGITransport(app=demo_phish_app),
                                demo_phish_server_url=self.settings.demo_phish_server_url,
                            )
                        with override_ctx:
                            raw_res = await asyncio.wait_for(
                                server.call_tool(tool_name, arguments),
                                timeout=effective_timeout,
                            )
                        envelope_result = _decode_mcp_result(raw_res, tool_name)
                    last_exc = None
                    break
                except Exception as exc:
                    last_exc = exc
                    retryable = _is_retryable_exception(exc)
                    if retryable and attempt < self.max_retries:
                        backoff = self.base_backoff_seconds * (2**attempt) + random.uniform(  # noqa: S311
                            0.0, max(0.01, self.base_backoff_seconds * 0.5)
                        )
                        await asyncio.sleep(backoff)
                        continue
                    break

            if envelope_result is not None:
                envelope = envelope_result
                if envelope.error_code in _TRANSIENT_ERROR_CODES:
                    self._breaker.record_failure(server_name)
                else:
                    self._breaker.record_success(server_name)
            else:
                final_exc = last_exc or RuntimeError("Unknown MCP call failure")
                err_id = f"tc_err_{uuid.uuid4().hex[:10]}"
                safe_err = redact_secrets(str(final_exc))[0]
                if isinstance(final_exc, (httpx.HTTPError, OSError, ConnectionError, TimeoutError)):
                    self._breaker.record_failure(server_name)
                # Fail closed with explicit MCP_WORKER_UNAVAILABLE code on HTTP transport failure.
                if self.settings.mcp_transport == "http" and isinstance(
                    final_exc,
                    (httpx.HTTPError, OSError, ConnectionError, TimeoutError, ExceptionGroup),
                ):
                    err_code = "MCP_WORKER_UNAVAILABLE"
                    safe_err = f"Isolated MCP worker '{server_name}' unreachable (fail-closed): {safe_err}"
                else:
                    err_code = type(final_exc).__name__.upper()
                envelope = ToolEnvelope(
                    tool_call_id=err_id,
                    tool_name=tool_name,
                    provider_mode=ProviderMode.UNCONFIGURED,
                    tainted=True,
                    duration_ms=0,
                    raw_output_sha256=sha256_json({"error": safe_err, "error_code": err_code}),
                    data={},
                    warnings=[],
                    error=safe_err,
                    error_code=err_code,
                )

        entry = self.ledger.append(
            case_id=case_id,
            event_type=LedgerEventType.TOOL_CALL,
            actor_type=ActorType.MCP_TOOL,
            actor_id=f"{server_name}.{tool_name}",
            tool_call_id=envelope.tool_call_id,
            input_sha256=input_sha,
            output_sha256=envelope.raw_output_sha256,
            artifact_sha256=artifact_sha256,
            metadata={
                "server": server_name,
                "tool": tool_name,
                "agent": agent_name,
                "transport": self.settings.mcp_transport,
                "provider_mode": envelope.provider_mode.value,
                "duration_ms": envelope.duration_ms,
                "has_error": envelope.error is not None,
                "error_code": envelope.error_code,
            },
        )
        ref = LedgerRef(
            seq_id=entry.seq_id,
            entry_hash=entry.entry_hash,
            tool_name=tool_name,
            timestamp_utc=datetime.fromisoformat(entry.timestamp_utc.replace("Z", "+00:00"))
            if entry.timestamp_utc.endswith("Z")
            else datetime.now(UTC),
        )

        self.event_bus.publish(
            case_id=case_id,
            event_type="tool.failed" if envelope.error else "tool.completed",
            agent=agent_name,
            payload={
                "server": server_name,
                "tool": tool_name,
                "tool_call_id": envelope.tool_call_id,
                "transport": self.settings.mcp_transport,
                "provider_mode": envelope.provider_mode.value,
                "duration_ms": envelope.duration_ms,
                "error": envelope.error,
                "error_code": envelope.error_code,
            },
            ledger_entry_hash=entry.entry_hash,
        )
        return envelope, ref

