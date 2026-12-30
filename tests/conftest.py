"""Shared pytest fixtures for PROJECT ADHIKSHA."""

from __future__ import annotations

from pathlib import Path

import pytest

from adhiksha.config import Settings
from adhiksha.db.database import AppDatabase
from adhiksha.ledger.sqlite_ledger import SQLiteForensicLedger
from adhiksha.ledger.vault import EvidenceVault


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
