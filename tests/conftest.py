"""Shared pytest fixtures for PROJECT ADHIKSHA (hermetic host-env isolation)."""

from __future__ import annotations

import atexit
import os
import shutil
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

# Prevent module-level `app = create_app()` in adhiksha.main from mutating ./storage during collection.
_PYTEST_STORAGE_DIR = tempfile.mkdtemp(prefix="adhiksha_pytest_storage_")
os.environ["STORAGE_ROOT"] = _PYTEST_STORAGE_DIR
atexit.register(shutil.rmtree, _PYTEST_STORAGE_DIR, True)

from adhiksha.config import Settings, get_settings  # noqa: E402
from adhiksha.db.database import AppDatabase  # noqa: E402
from adhiksha.ledger.sqlite_ledger import SQLiteForensicLedger  # noqa: E402
from adhiksha.ledger.vault import EvidenceVault  # noqa: E402

# External provider credentials and runtime overrides stripped before every test so host
# developer environments (Windows/macOS/Linux) never leak into deterministic test runs.
_HERMETIC_ENV_VARS: tuple[str, ...] = (
    "GEMINI_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "VLLM_API_KEY",
    "VLLM_BASE_URL",
    "OLLAMA_BASE_URL",
    "VT_API_KEY",
    "ABUSEIPDB_API_KEY",
    "URLSCAN_API_KEY",
    "GITHUB_TOKEN",
    "ETHERSCAN_API_KEY",
    "TRONGRID_API_KEY",
    "SHODAN_API_KEY",
    "CENSYS_API_ID",
    "CENSYS_API_SECRET",
    "GHIDRA_MCP_URL",
    "FRIDA_MCP_URL",
    "ADHIKSHA_API_KEY",
    "ADHIKSHA_ENV",
    "EXECUTION_MODE",
    "AUTH_MODE",
    "JWT_SECRET_KEY",
    "OIDC_ISSUER_URL",
    "OIDC_JWKS_URL",
    "OIDC_AUDIENCE",
    "LOCAL_OFFICER_BOOTSTRAP_USER",
    "LOCAL_OFFICER_BOOTSTRAP_PASSWORD",
    "LLM_PROVIDER",
    "LLM_MODEL",
    "LLM_MODEL_INTAKE",
    "LLM_MODEL_RE_SYNTH",
    "LLM_MODEL_ACTION",
    "GRAPH_BACKEND",
    "NEO4J_URI",
    "NEO4J_USER",
    "NEO4J_PASSWORD",
    "LEDGER_BACKEND",
    "LEDGER_POSTGRES_DSN",
    "LEDGER_SIGNING_KEY_PATH",
    "LEDGER_SIGNING_KEY_B64",
    "LEDGER_PUBLIC_KEYRING_JSON",
    "LEDGER_ANCHOR_MIRROR_PATH",
    "LEDGER_ANCHOR_WORM_URL",
    "LEDGER_ANCHOR_WORM_BEARER_TOKEN",
    "WS_FANOUT_BACKEND",
    "REDIS_URL",
    "MCP_TRANSPORT",
    "ALLOW_IN_PROCESS_MCP_DEV",
    "OCR_BACKEND",
    "HITL_ENABLED",
    "HITL_AUTO_APPROVE_DEMO",
    "HITL_REQUIRE_PER_HOP",
    "CORS_ALLOWED_ORIGINS",
    "ENABLE_LIVE_TELEGRAM_PASSIVE_CHECK",
    "AGENCY_BANK_UPI_BASE_URL",
    "AGENCY_BANK_UPI_API_TOKEN",
    "WEB_SANDBOX_ENABLED",
)


@pytest.fixture(autouse=True)
def _isolate_host_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Ensure tests start with zero leaked external API keys or runtime env overrides."""
    for key in _HERMETIC_ENV_VARS:
        monkeypatch.delenv(key, raising=False)
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def tmp_settings(tmp_path: Path) -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        adhiksha_env="development",
        execution_mode="demo",
        llm_provider="mock_deterministic",
        storage_root=tmp_path / "storage",
    )


@pytest.fixture
def temp_ledger(tmp_path: Path) -> SQLiteForensicLedger:
    return SQLiteForensicLedger(tmp_path / "ledger.db")


@pytest.fixture
def temp_vault(tmp_path: Path) -> EvidenceVault:
    return EvidenceVault(tmp_path / "vault")


@pytest.fixture
def temp_app_db(tmp_path: Path) -> AppDatabase:
    return AppDatabase(tmp_path / "adhiksha.db")
