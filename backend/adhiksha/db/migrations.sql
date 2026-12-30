-- PROJECT ADHIKSHA — Relational App & Graph Persistence DDL (SQLite WAL)

CREATE TABLE IF NOT EXISTS cases (
    case_id               TEXT PRIMARY KEY,
    title                 TEXT NOT NULL,
    execution_mode        TEXT NOT NULL,
    status                TEXT NOT NULL,
    crime_category        TEXT NOT NULL DEFAULT 'unknown',
    crime_confidence      TEXT NOT NULL DEFAULT 'unverified',
    officer_id            TEXT NOT NULL,
    raw_complaint_text    TEXT NOT NULL DEFAULT '',
    seed_url              TEXT,
    primary_syndicate_id  TEXT,
    attribution_score     INTEGER,
    pending_hitl_json     TEXT,
    archived              INTEGER NOT NULL DEFAULT 0,
    created_at_utc        TEXT NOT NULL,
    updated_at_utc        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cases_status ON cases(status, archived);

CREATE TABLE IF NOT EXISTS artifacts (
    artifact_id           TEXT PRIMARY KEY,
    case_id               TEXT NOT NULL,
    filename              TEXT NOT NULL,
    artifact_type         TEXT NOT NULL,
    mime_type             TEXT NOT NULL,
    size_bytes            INTEGER NOT NULL,
    sha256                TEXT NOT NULL,
    md5                   TEXT NOT NULL,
    sha1                  TEXT NOT NULL,
    vault_relpath         TEXT NOT NULL,
    intake_timestamp_utc  TEXT NOT NULL,
    officer_id            TEXT NOT NULL,
    custody_ledger_seq    INTEGER NOT NULL,
    FOREIGN KEY (case_id) REFERENCES cases(case_id)
);

CREATE INDEX IF NOT EXISTS idx_artifacts_case ON artifacts(case_id);

CREATE TABLE IF NOT EXISTS iocs (
    case_id               TEXT NOT NULL,
    ioc_id                TEXT NOT NULL,
    ioc_type              TEXT NOT NULL,
    normalized_value      TEXT NOT NULL,
    display_value         TEXT NOT NULL,
    raw_value_hash        TEXT NOT NULL,
    source_artifact_id    TEXT,
    source_tool_call_id   TEXT NOT NULL,
    discovered_by_agent   TEXT NOT NULL,
    pivot_depth           INTEGER NOT NULL DEFAULT 0,
    confidence            TEXT NOT NULL,
    provider_mode         TEXT NOT NULL,
    first_seen_utc        TEXT NOT NULL,
    tags_json             TEXT NOT NULL DEFAULT '[]',
    metadata_json         TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (case_id, ioc_id),
    FOREIGN KEY (case_id) REFERENCES cases(case_id)
);

CREATE INDEX IF NOT EXISTS idx_iocs_type ON iocs(case_id, ioc_type);

CREATE TABLE IF NOT EXISTS case_events (
    seq                   INTEGER NOT NULL,
    case_id               TEXT NOT NULL,
    event_id              TEXT NOT NULL UNIQUE,
    timestamp_utc         TEXT NOT NULL,
    event_type            TEXT NOT NULL,
    agent                 TEXT NOT NULL,
    payload_json          TEXT NOT NULL,
    ledger_entry_hash     TEXT,
    PRIMARY KEY (case_id, seq)
);

CREATE TABLE IF NOT EXISTS case_re_reports (
    case_id               TEXT PRIMARY KEY,
    apk_results_json      TEXT NOT NULL DEFAULT '[]',
    web_results_json      TEXT NOT NULL DEFAULT '[]',
    image_ocr_json        TEXT NOT NULL DEFAULT '[]',
    firewall_events_json  TEXT NOT NULL DEFAULT '[]',
    updated_at_utc        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS osint_pivots (
    pivot_id              TEXT PRIMARY KEY,
    case_id               TEXT NOT NULL,
    pivot_depth           INTEGER NOT NULL,
    query_ioc_id          TEXT NOT NULL,
    query_ioc_value       TEXT NOT NULL,
    adapter_name          TEXT NOT NULL,
    tool_name             TEXT NOT NULL,
    provider_mode         TEXT NOT NULL,
    tool_call_id          TEXT NOT NULL,
    summary               TEXT NOT NULL,
    discovered_iocs_json  TEXT NOT NULL DEFAULT '[]',
    infra_edges_json      TEXT NOT NULL DEFAULT '[]',
    raw_evidence_sha256   TEXT NOT NULL,
    error_code            TEXT,
    duration_ms           INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_osint_case ON osint_pivots(case_id, pivot_depth);

CREATE TABLE IF NOT EXISTS action_plans (
    case_id               TEXT PRIMARY KEY,
    hypothesis_json       TEXT,
    ranked_leads_json     TEXT NOT NULL DEFAULT '[]',
    data_gaps_json        TEXT NOT NULL DEFAULT '[]',
    report_json_art_id    TEXT,
    report_pdf_art_id     TEXT,
    report_stix_art_id    TEXT,
    updated_at_utc        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS draft_notices (
    notice_id             TEXT PRIMARY KEY,
    case_id               TEXT NOT NULL,
    authority_type        TEXT NOT NULL,
    recipient_category    TEXT NOT NULL,
    recipient_placeholder TEXT NOT NULL,
    subject               TEXT NOT NULL,
    cited_iocs_json       TEXT NOT NULL DEFAULT '[]',
    cited_tools_json      TEXT NOT NULL DEFAULT '[]',
    body_markdown         TEXT NOT NULL,
    watermark             TEXT NOT NULL,
    approved_by_officer   TEXT,
    officer_badge_id      TEXT,
    station_name          TEXT,
    approved_at_utc       TEXT
);

CREATE INDEX IF NOT EXISTS idx_notices_case ON draft_notices(case_id);

CREATE TABLE IF NOT EXISTS hitl_decisions (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id               TEXT NOT NULL,
    gate_name             TEXT NOT NULL,
    status                TEXT NOT NULL,
    requested_at_utc      TEXT NOT NULL,
    candidate_items_json  TEXT NOT NULL DEFAULT '[]',
    approved_ids_json     TEXT NOT NULL DEFAULT '[]',
    decided_by_officer    TEXT,
    decided_at_utc        TEXT,
    decision_note         TEXT,
    ledger_seq_id         INTEGER
);

CREATE INDEX IF NOT EXISTS idx_hitl_case ON hitl_decisions(case_id);

-- Knowledge Graph SQLite fallback persistence tables (used by Phase 3 SQLiteNetworkXGraphStore)
CREATE TABLE IF NOT EXISTS kg_nodes (
    node_id               TEXT PRIMARY KEY,
    label                 TEXT NOT NULL,
    display_label         TEXT NOT NULL,
    properties_json       TEXT NOT NULL DEFAULT '{}',
    case_ids_json         TEXT NOT NULL DEFAULT '[]',
    provider_mode         TEXT NOT NULL DEFAULT 'live',
    updated_at_utc        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS kg_edges (
    edge_id               TEXT PRIMARY KEY,
    source_id             TEXT NOT NULL,
    target_id             TEXT NOT NULL,
    label                 TEXT NOT NULL,
    weight                REAL NOT NULL DEFAULT 0.0,
    confidence            TEXT NOT NULL DEFAULT 'medium',
    source_tool_call_id   TEXT NOT NULL DEFAULT '',
    provider_mode         TEXT NOT NULL DEFAULT 'live',
    properties_json       TEXT NOT NULL DEFAULT '{}',
    updated_at_utc        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_kg_edges_src ON kg_edges(source_id);
CREATE INDEX IF NOT EXISTS idx_kg_edges_dst ON kg_edges(target_id);

CREATE TABLE IF NOT EXISTS kg_clusters (
    cluster_id            TEXT PRIMARY KEY,
    label                 TEXT NOT NULL,
    case_ids_json         TEXT NOT NULL DEFAULT '[]',
    case_count            INTEGER NOT NULL DEFAULT 0,
    cohesion_score        REAL NOT NULL DEFAULT 0.0,
    shared_node_ids_json  TEXT NOT NULL DEFAULT '[]',
    shared_summary_json   TEXT NOT NULL DEFAULT '[]',
    weakest_opsec_node_id TEXT,
    created_at_utc        TEXT NOT NULL
);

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
