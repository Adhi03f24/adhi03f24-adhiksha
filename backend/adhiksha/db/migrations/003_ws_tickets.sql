-- Versioned migration 003: Shared single-use WebSocket tickets table for multi-worker uvicorn.

CREATE TABLE IF NOT EXISTS ws_tickets (
    ticket_hash           TEXT PRIMARY KEY,
    case_id               TEXT NOT NULL,
    officer_json          TEXT NOT NULL,
    expires_at_epoch      REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ws_tickets_expires ON ws_tickets(expires_at_epoch);
