"""Unit tests for MCPToolClient bounded retry/jitter and per-server circuit breaker (P2-2)."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import httpx
from mcp_servers.common.envelope import ToolEnvelope

from adhiksha.agents.mcp_client import MCPToolClient, ServerCircuitBreaker
from adhiksha.api.events import EventBus
from adhiksha.config import Settings
from adhiksha.db.database import AppDatabase
from adhiksha.ledger.sqlite_ledger import SQLiteForensicLedger
from adhiksha.schemas.enums import ProviderMode


def _make_client(
    tmp_path: Path,
    *,
    max_retries: int = 2,
    failure_threshold: int = 2,
    cooldown_seconds: float = 0.05,
) -> MCPToolClient:
    settings = Settings(
        storage_root=tmp_path,
        execution_mode="demo",
        auth_mode="optional",
        mcp_transport="http",
        mcp_osint_free_url="http://127.0.0.1:18103/mcp",
    )
    db = AppDatabase(settings.app_db_path)
    ledger = SQLiteForensicLedger(settings.ledger_db_path)
    bus = EventBus(db)
    return MCPToolClient(
        settings=settings,
        ledger=ledger,
        event_bus=bus,
        max_retries=max_retries,
        base_backoff_seconds=0.005,
        circuit_failure_threshold=failure_threshold,
        circuit_cooldown_seconds=cooldown_seconds,
    )


def _ok_envelope(tool_name: str) -> ToolEnvelope:
    return ToolEnvelope(
        tool_call_id="tc_ok_1",
        tool_name=tool_name,
        provider_mode=ProviderMode.DEMO_FIXTURE,
        tainted=False,
        duration_ms=1,
        raw_output_sha256="a" * 64,
        data={"ok": True},
    )


def test_circuit_breaker_opens_and_recovers() -> None:
    async def _run() -> None:
        cb = ServerCircuitBreaker(failure_threshold=2, cooldown_seconds=0.05)
        assert cb.state("s1") == "closed"
        cb.record_failure("s1")
        assert cb.state("s1") == "closed"
        cb.record_failure("s1")
        assert cb.state("s1") == "open"
        await asyncio.sleep(0.06)
        assert cb.state("s1") == "closed"

    asyncio.run(_run())


def test_mcp_client_retries_transient_timeout_then_succeeds(tmp_path: Path) -> None:
    client = _make_client(tmp_path, max_retries=2, failure_threshold=5)
    calls = 0

    async def _flaky(url: str, tool_name: str, args: dict[str, Any], timeout_s: float) -> ToolEnvelope:
        nonlocal calls
        del url, args, timeout_s
        calls += 1
        if calls < 2:
            raise httpx.ConnectTimeout("simulated timeout")
        return _ok_envelope(tool_name)

    client._call_remote_http = _flaky  # type: ignore[method-assign]
    env, _ = asyncio.run(
        client.call_tool("mcp_osint_free", "osint_dns_lookup", {"domain": "example.test"}, case_id="C1", agent_name="osint_agent")
    )
    assert env.error is None
    assert env.data == {"ok": True}
    assert calls == 2
    assert client.circuit_states()["mcp_osint_free"] == "closed"


def test_mcp_client_skips_retry_on_400_and_opens_circuit_on_repeated_failures(tmp_path: Path) -> None:
    client = _make_client(tmp_path, max_retries=2, failure_threshold=2, cooldown_seconds=5.0)
    req = httpx.Request("POST", "http://127.0.0.1:18103/mcp")
    resp_400 = httpx.Response(400, request=req)
    mock_400 = AsyncMock(side_effect=httpx.HTTPStatusError("bad request", request=req, response=resp_400))
    client._call_remote_http = mock_400  # type: ignore[method-assign]

    env1, _ = asyncio.run(
        client.call_tool("mcp_osint_free", "osint_dns_lookup", {}, case_id="C2", agent_name="osint_agent")
    )
    assert env1.error_code == "MCP_WORKER_UNAVAILABLE"
    assert mock_400.await_count == 1  # non-retryable 400 must not retry

    # Second failure trips threshold=2 -> circuit opens.
    asyncio.run(
        client.call_tool("mcp_osint_free", "osint_dns_lookup", {}, case_id="C2", agent_name="osint_agent")
    )
    assert client.circuit_states()["mcp_osint_free"] == "open"

    # Third call short-circuits immediately with CIRCUIT_OPEN without hitting remote.
    calls_before = mock_400.await_count
    env3, _ = asyncio.run(
        client.call_tool("mcp_osint_free", "osint_dns_lookup", {}, case_id="C2", agent_name="osint_agent")
    )
    assert env3.error_code == "CIRCUIT_OPEN"
    assert mock_400.await_count == calls_before
