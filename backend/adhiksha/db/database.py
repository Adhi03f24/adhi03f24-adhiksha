"""SQLite WAL connection helper and versioned, idempotent SQL migration runner."""

from __future__ import annotations

import datetime as dt
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

MIGRATIONS_PATH = Path(__file__).with_name("migrations.sql")
MIGRATIONS_DIR = Path(__file__).with_name("migrations")


class AppDatabase:
    """Manages connections and versioned schema migrations for adhiksha.db."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_schema()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=15000;")
        return conn

    @contextmanager
    def session(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            yield conn
        finally:
            conn.close()

    def _ensure_column(
        self,
        conn: sqlite3.Connection,
        table: str,
        column: str,
        col_ddl: str,
    ) -> None:
        cols = {str(r["name"]) for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_ddl}")

    def init_schema(self) -> None:
        with self.session() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_version (
                    version         TEXT PRIMARY KEY,
                    applied_at_utc  TEXT NOT NULL
                )
                """
            )
            applied = {str(r["version"]) for r in conn.execute("SELECT version FROM schema_version").fetchall()}

            # 001_initial: baseline schema (idempotent CREATE TABLE IF NOT EXISTS).
            if "001_initial" not in applied:
                ddl = MIGRATIONS_PATH.read_text(encoding="utf-8")
                conn.executescript(ddl)
                conn.execute(
                    "INSERT OR IGNORE INTO schema_version (version, applied_at_utc) VALUES (?, ?)",
                    ("001_initial", dt.datetime.now(dt.UTC).isoformat()),
                )

            # 002_v1_hardening: first-class investigating_unit & priority columns + officers + ledger_anchors.
            if "002_v1_hardening" not in applied:
                self._ensure_column(
                    conn,
                    "cases",
                    "investigating_unit",
                    "TEXT NOT NULL DEFAULT 'Cyber Crime Police Station'",
                )
                self._ensure_column(
                    conn,
                    "cases",
                    "priority",
                    "TEXT NOT NULL DEFAULT 'high'",
                )
                mig_002 = MIGRATIONS_DIR / "002_v1_hardening.sql"
                if mig_002.is_file():
                    conn.executescript(mig_002.read_text(encoding="utf-8"))
                conn.execute(
                    "INSERT OR IGNORE INTO schema_version (version, applied_at_utc) VALUES (?, ?)",
                    ("002_v1_hardening", dt.datetime.now(dt.UTC).isoformat()),
                )

            # 003_ws_tickets: shared SQLite WAL store for single-use WS tickets across workers.
            if "003_ws_tickets" not in applied:
                mig_003 = MIGRATIONS_DIR / "003_ws_tickets.sql"
                if mig_003.is_file():
                    conn.executescript(mig_003.read_text(encoding="utf-8"))
                conn.execute(
                    "INSERT OR IGNORE INTO schema_version (version, applied_at_utc) VALUES (?, ?)",
                    ("003_ws_tickets", dt.datetime.now(dt.UTC).isoformat()),
                )

            # 004_v1_1_officers_and_anchors: officers.is_active, officers.token_version, ledger_anchors.worm_mirror.
            if "004_v1_1_officers_and_anchors" not in applied:
                officer_cols = {
                    str(r["name"]) for r in conn.execute("PRAGMA table_info(officers)").fetchall()
                }
                self._ensure_column(conn, "officers", "is_active", "INTEGER NOT NULL DEFAULT 1")
                if "active" in officer_cols and "is_active" not in officer_cols:
                    conn.execute("UPDATE officers SET is_active = active")
                self._ensure_column(conn, "officers", "token_version", "INTEGER NOT NULL DEFAULT 0")
                self._ensure_column(
                    conn,
                    "ledger_anchors",
                    "worm_mirror",
                    "TEXT NOT NULL DEFAULT 'unconfigured'",
                )
                conn.execute(
                    "INSERT OR IGNORE INTO schema_version (version, applied_at_utc) VALUES (?, ?)",
                    ("004_v1_1_officers_and_anchors", dt.datetime.now(dt.UTC).isoformat()),
                )
