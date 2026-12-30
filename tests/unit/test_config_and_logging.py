"""Unit tests for config validation, mode invariants, and secret-redacting JSON logs."""

from __future__ import annotations

import json
import logging

import pytest
from pydantic import ValidationError

from adhiksha.config import Settings
from adhiksha.logging_setup import JsonLogFormatter, SecretRedactionFilter


def test_default_settings_invariants(tmp_settings: Settings) -> None:
    assert tmp_settings.execution_mode == "demo"
    assert tmp_settings.llm_provider == "mock_deterministic"
    assert tmp_settings.hitl_enabled is True
    assert tmp_settings.auth_enabled is False
    assert tmp_settings.model_for_agent("action") == tmp_settings.llm_model

    summary = tmp_settings.public_runtime_summary()
    assert "gemini_api_key" not in summary
    assert "neo4j_password" not in summary
    assert summary["hitl_enabled"] is True
    assert summary["image_max_upload_mb"] == 15


def test_wildcard_cors_rejected() -> None:
    with pytest.raises(ValidationError, match="Wildcard CORS"):
        Settings(_env_file=None, cors_allowed_origins="*")  # type: ignore[call-arg]


def test_postgres_requires_dsn() -> None:
    with pytest.raises(ValidationError, match="LEDGER_POSTGRES_DSN"):
        Settings(_env_file=None, ledger_backend="postgres")  # type: ignore[call-arg]


def test_neo4j_requires_password() -> None:
    with pytest.raises(ValidationError, match="NEO4J_PASSWORD"):
        Settings(_env_file=None, graph_backend="neo4j")  # type: ignore[call-arg]


def test_live_mode_forbids_hitl_auto_approve_demo() -> None:
    with pytest.raises(ValidationError, match="HITL_AUTO_APPROVE_DEMO"):
        Settings(
            _env_file=None,  # type: ignore[call-arg]
            execution_mode="live",
            hitl_auto_approve_demo=True,
        )


def test_vllm_requires_base_url() -> None:
    with pytest.raises(ValidationError, match="VLLM_BASE_URL"):
        Settings(_env_file=None, llm_provider="vllm")  # type: ignore[call-arg]


def test_logging_redacts_secrets() -> None:
    fake_tg = "990000101:AAH_FAKE_DEMO_TOKEN_1234567890"
    fake_key = "sk-ant-TEST1234567890ABCDEFGHIJ"
    record = logging.LogRecord(
        name="adhiksha.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg=f"Extracted {fake_tg} and {fake_key}",
        args=(),
        exc_info=None,
    )
    record.extra_data = {"api_key": "SUPER_SECRET_VALUE_999", "case_id": "DEMO-2026-001"}

    redactor = SecretRedactionFilter()
    assert redactor.filter(record) is True
    formatted = JsonLogFormatter().format(record)
    parsed = json.loads(formatted)

    assert fake_tg not in formatted
    assert fake_key not in formatted
    assert "SUPER_SECRET_VALUE_999" not in formatted
    assert "sha256:" in parsed["message"]
    assert parsed["data"]["case_id"] == "DEMO-2026-001"
