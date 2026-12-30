-- Versioned migration 002: Sprint 2/3 v1.0 hardening columns & tables.
-- Note: database.py guards ALTER TABLE ADD COLUMN via PRAGMA table_info for idempotent upgrades.

CREATE TABLE IF NOT EXISTS officers (
    officer_id            TEXT PRIMARY KEY,
    username              TEXT NOT NULL UNIQUE,
    password_hash         TEXT NOT NULL,
    full_name             TEXT NOT NULL,
    badge_id              TEXT NOT NULL,
    unit_name             TEXT NOT NULL,
    role                  TEXT NOT NULL CHECK (role IN ('viewer', 'investigator', 'supervisor_approver', 'admin')),
    active                INTEGER NOT NULL DEFAULT 1,
    created_at_utc        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ledger_anchors (
    anchor_id             TEXT PRIMARY KEY,
    seq_id                INTEGER NOT NULL,
    head_hash             TEXT NOT NULL,
    key_id                TEXT NOT NULL,
    signature_b64         TEXT NOT NULL,
    anchored_at_utc       TEXT NOT NULL,
    actor_id              TEXT NOT NULL DEFAULT 'system'
);

CREATE TRIGGER IF NOT EXISTS trg_ledger_anchors_no_update
BEFORE UPDATE ON ledger_anchors
BEGIN
    SELECT RAISE(ABORT, 'ledger_anchors is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_ledger_anchors_no_delete
BEFORE DELETE ON ledger_anchors
BEGIN
    SELECT RAISE(ABORT, 'ledger_anchors is append-only');
END;

CREATE INDEX IF NOT EXISTS idx_cases_unit_priority ON cases(investigating_unit, priority, archived);
