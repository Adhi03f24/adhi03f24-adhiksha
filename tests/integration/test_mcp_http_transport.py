"""Integration tests for P0-1 streamable-HTTP FastMCP container RPC & fail-closed behavior."""

from __future__ import annotations

import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
from pydantic import SecretStr, ValidationError

from adhiksha.agents.mcp_client import MCPToolClient
from adhiksha.api.events import EventBus
from adhiksha.config import Settings
from adhiksha.db.database import AppDatabase
from adhiksha.ledger.sqlite_ledger import SQLiteForensicLedger
from adhiksha.schemas.enums import ProviderMode


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_live_mode_rejects_in_process_mcp_transport(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="MCP_TRANSPORT=http"):
        Settings(
            execution_mode="live",
            mcp_transport="in_process",
            allow_in_process_mcp_dev=False,
            jwt_secret_key=SecretStr("x" * 40),
            storage_root=tmp_path,
        )


@pytest.mark.asyncio
async def test_http_transport_vault_path_translation_and_fail_closed(tmp_path: Path) -> None:
    closed_port = _free_port()
    settings = Settings(
        execution_mode="demo",
        mcp_transport="http",
        mcp_govt_adapters_url=f"http://127.0.0.1:{closed_port}/mcp",
        mcp_apk_re_url=f"http://127.0.0.1:{closed_port}/mcp",
        mcp_shared_vault_mount="/ro_vault",
        mcp_http_timeout_seconds=5.0,
        storage_root=tmp_path,
    )
    settings.ensure_storage_dirs()
    app_db = AppDatabase(settings.app_db_path)
    ledger = SQLiteForensicLedger(settings.ledger_db_path)
    bus = EventBus(app_db)
    client = MCPToolClient(settings=settings, ledger=ledger, event_bus=bus)

    # Confirm no in-process servers were loaded when transport == "http".
    assert client._servers == {}

    # Confirm host vault path translates to worker read-only mount.
    host_blob = settings.vault_dir / "ab" / "cd" / "sample.apk"
    translated = client._translate_args_for_remote({"artifact_path": str(host_blob)})
    assert translated["artifact_path"] == "/ro_vault/ab/cd/sample.apk"

    # Unreachable worker MUST fail closed with MCP_WORKER_UNAVAILABLE and log ledger entry.
    env, ref = await client.call_tool(
        "mcp_govt_adapters",
        "govt_list_adapter_capabilities",
        {},
        case_id="CASE-HTTP-FAIL",
        agent_name="test",
        timeout_s=5.0,
    )
    assert env.error is not None
    assert env.error_code == "MCP_WORKER_UNAVAILABLE"
    assert env.provider_mode == ProviderMode.UNCONFIGURED
    assert ref.seq_id >= 1


@pytest.mark.asyncio
async def test_http_transport_live_streamable_http_roundtrip(tmp_path: Path) -> None:
    port = _free_port()
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "mcp_servers.mcp_govt_adapters.server",
            "--transport",
            "streamable-http",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        # Wait for listening socket (up to 10s).
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                if s.connect_ex(("127.0.0.1", port)) == 0:
                    break
            time.sleep(0.1)
        else:
            pytest.fail(f"FastMCP streamable-http server failed to bind port {port}")

        settings = Settings(
            execution_mode="demo",
            mcp_transport="http",
            mcp_govt_adapters_url=f"http://127.0.0.1:{port}/mcp",
            mcp_http_timeout_seconds=10.0,
            storage_root=tmp_path,
        )
        settings.ensure_storage_dirs()
        app_db = AppDatabase(settings.app_db_path)
        ledger = SQLiteForensicLedger(settings.ledger_db_path)
        bus = EventBus(app_db)
        client = MCPToolClient(settings=settings, ledger=ledger, event_bus=bus)

        env, ref = await client.call_tool(
            "mcp_govt_adapters",
            "govt_list_adapter_capabilities",
            {},
            case_id="CASE-HTTP-OK",
            agent_name="test",
            timeout_s=10.0,
        )
        assert env.error is None, env.error
        assert "adapters" in env.data
        assert ref.seq_id >= 1
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
