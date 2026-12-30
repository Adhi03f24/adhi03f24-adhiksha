# PROJECT ADHIKSHA `v1.0` — Complete Technical & Operator Documentation

> **Full Name:** **ADHIKSHA** — *Autonomous Digital Investigation, Hunter & Intelligence Knowledge-graph System for Holistic Attribution*
> **Codebase Snapshot (`v1.0.0` Final):** `212` source/test/CI files · `201` passing pytest tests (`0` warnings) · `0` TODO/FIXME placeholders · `38` REST + `1` WebSocket + `4` Next.js BFF endpoints · `28` FastMCP tools · `15` graph node types · `7` edge types · `7` War Room screens (`20` verified `1440×900` screenshots, `0` console errors, `0` hydration warnings)
> **Companion Docs:** [`README.md`](README.md) (installation, usage & feature guide) · [`IMPROVEMENT.md`](IMPROVEMENT.md) (honest `v1.0` post-hardening audit & `v1.1` roadmap)

---

## Table of Contents

1. [System Architecture](#1-system-architecture)
2. [Codebase Layout & Metrics](#2-codebase-layout--metrics)
3. [Visual Walkthrough — Every Page, Tab, Option & Control (20 Screenshots)](#3-visual-walkthrough--every-page-tab-option--control-20-screenshots)
   - [3.1 Officer Sign-In Portal (`/login`)](#31-officer-sign-in-portal-login)
   - [3.2 Overview & Evidence Intake (`/`)](#32-overview--evidence-intake-)
   - [3.3 Adapters, Diagnostics & Training Sandbox (`/settings`)](#33-adapters-diagnostics--training-sandbox-settings)
   - [3.4 Live Investigation War Room & Per-Hop HITL Gates (`/cases/[caseId]`)](#34-live-investigation-war-room--per-hop-hitl-gates-casescaseid)
   - [3.5 Attribution & Syndicate Knowledge Graph (`/cases/[caseId]/graph`)](#35-attribution--syndicate-knowledge-graph-casescaseidgraph)
   - [3.6 Reverse-Engineering, OCR, OSINT & Firewall Inspector (`/cases/[caseId]/forensics`)](#36-reverse-engineering-ocr-osint--firewall-inspector-casescaseidforensics)
   - [3.7 Unmasking Plan, Legal Notices & Exports (`/cases/[caseId]/action-plan`)](#37-unmasking-plan-legal-notices--exports-casescaseidaction-plan)
   - [3.8 Immutable Audit Ledger (`/ledger`) & Quick-Jump Palette (`⌘K`)](#38-immutable-audit-ledger-ledger--quick-jump-palette-k)
4. [LangGraph 5-Agent Orchestration & Per-Hop HITL Gates](#4-langgraph-5-agent-orchestration--per-hop-hitl-gates)
5. [All 4 FastMCP Servers & 28 Tool Contracts](#5-all-4-fastmcp-servers--28-tool-contracts)
6. [Knowledge Graph Ontology, Clustering & OPSEC Scoring](#6-knowledge-graph-ontology-clustering--opsec-scoring)
7. [Security, Isolation, Auth/RBAC & Prompt-Injection Firewall](#7-security-isolation-authrbac--prompt-injection-firewall)
8. [Immutable Audit Ledger, Ed25519 Anchors, Evidence Vault & Exports](#8-immutable-audit-ledger-ed25519-anchors-evidence-vault--exports)
9. [Complete REST, WebSocket & BFF API Reference](#9-complete-rest-websocket--bff-api-reference)
10. [Configuration Reference (`.env`)](#10-configuration-reference-env)
11. [Deployment, CI/CD & Verification](#11-deployment-cicd--verification)

---

## 1. System Architecture

ADHIKSHA `v1.0` separates untrusted artifact parsing, browser session security, OSINT pivoting, graph intelligence, and court-ready legal drafting behind explicit trust boundaries:

```mermaid
flowchart LR
    Browser["Investigator Browser<br/>(Next.js 15 Tactical War Room)"]
    BFF["Next.js App Router BFF<br/>(/api/auth/* · /api/proxy/api/v1/*)<br/>HttpOnly SameSite=Strict Cookie"]
    API["FastAPI + WS Server (:8000)<br/>JWT/OIDC RBAC · WS Tickets<br/>Streaming 1 MiB Upload Cap"]
    LG["LangGraph 5-Agent State Machine<br/>(AsyncSqliteSaver + Allowlisted Serde<br/>+ Lifespan Restart Recovery)"]

    subgraph Agents["Autonomous Agent Graph"]
        I["1. intake_agent<br/>SHA-256 · PDF/OCR · MO Triage"]
        R["2. re_agent<br/>Static APK · Packer Check · Web · YARA"]
        G1{{"HITL Gate #1<br/>osint_approval_gate<br/>(Anti-Canary Per-Hop)"}}
        O["3. osint_agent<br/>Bounded Pivot Loop + VT/URLScan/AbuseIPDB"]
        G["4. graph_agent<br/>Entity Res · Clustering · OPSEC"]
        G2{{"HITL Gate #2<br/>legal_notice_approval_gate"}}
        A["5. action_agent<br/>Citations · BNSS 94 · BSA 63 · STIX 2.1"]
    end

    subgraph MCP["4 Isolated FastMCP Workers (MCP_TRANSPORT=http + Circuit Breaker)"]
        APK["mcp-apk-re :8101<br/>(7 tools · internal apk_re_net · :ro vault)"]
        WEB["mcp-web-re :8102<br/>(5 tools · Playwright + Egress Proxy)"]
        OSINT["mcp-osint-free :8103<br/>(9 tools · Passive OSINT)"]
        GOVT["mcp-govt-adapters :8104<br/>(7 tools · Agency Protocols)"]
    end

    KG[("Knowledge Graph<br/>SQLite+NetworkX (default)<br/>Neo4j 5.25 (optional profile)")]
    LD[("Immutable Ledger<br/>SHA-256 Hash Chain + Ed25519 Anchors<br/>SQLite WAL / PostgreSQL")]
    VLT[("Content-Addressed<br/>Evidence Vault (0440)")]
    FAN["EventFanout<br/>InMemory (default) / Redis Pub/Sub"]

    Browser <-->|"Same-Origin Cookies"| BFF
    Browser <-->|"WS ?ticket=<30s single-use>"| API
    BFF <-->|"Bearer JWT"| API
    API --> LG
    API --> FAN
    LG --> I --> R --> G1 --> O --> G --> G2 --> A
    I -.->|"No APK/URL"| G1
    O -.->|"Depth+1 Gate"| G1
    G1 -.->|"Skip OSINT"| G
    R --> APK
    R --> WEB
    O --> OSINT
    O --> GOVT
    G --> KG
    LG --> LD
    API --> VLT
```

### Core Engineering Invariants
- **True Container Isolation (`MCP_TRANSPORT=http`):** Enforced in `EXECUTION_MODE=live` (unless `ALLOW_IN_PROCESS_MCP_DEV=true`). When `http` is active, parser modules are not even imported into the FastAPI process. Failures fail closed with `MCP_WORKER_UNAVAILABLE` and trip the per-server `ServerCircuitBreaker` (`CIRCUIT_OPEN`).
- **Cryptographic Non-Repudiation:** All `INTAKE`, `HITL_DECISION`, `CASE_ARCHIVE`, and `NOTICE_APPROVAL` ledger entries bind `actor_id` exclusively to the authenticated JWT principal (`badge_id:officer_id`), ignoring spoofable client form fields.
- **Anti-Hallucination & Citation Verification:** Every claim in `action_agent` is verified against real `tool_call_id`s in `ledger_refs`. Unknown citations are stripped and recorded in `data_gaps`.
- **Simulated-Evidence Tagging:** Any case/export referencing synthetic demo fixtures or mock adapters stamps `labels: ["simulated-demo"]` and `x_adhiksha_simulated: true` so training IOCs never pollute live CERT-In/bank blocklists.
- **Zero-Secret Leakage:** Raw Telegram bot tokens and embedded API keys are redacted immediately by `secret_redactor.py` and correlated solely via deterministic `SHA-256` hashes. `frontend/.next/static/` contains zero API keys.

---

## 2. Codebase Layout & Metrics

| Directory | Files | Lines | Responsibility |
| :--- | :---: | :---: | :--- |
| `backend/` | 80 | 14,540 | FastAPI app, JWT/OIDC RBAC, WS tickets, Redis/memory fanout, SQL migrations (`002_v1_hardening.sql`), PDF/OCR extractors, LLM router, ledger + Ed25519 anchors, streaming vault, dual GraphStore, LangGraph 5-agent orchestrator, PDF/JSON/STIX exports |
| `mcp_servers/` | 33 | 8,653 | All 4 FastMCP servers (`mcp_apk_re` incl. `packer_detector.py`, `mcp_web_re`, `mcp_osint_free`, `mcp_govt_adapters`), shared `ToolEnvelope`, YARA rules |
| `sandboxes/` | 4 | 804 | SSRF-enforcing HTTP/CONNECT egress proxy & hardened seccomp JSON profile |
| `demo_fixtures/` | 7 | 537 | Deterministic Ed25519 synthetic APK generator, UPI receipt PNG generator, harmless local `demo_phish_server` |
| `frontend/src/` | 51 | 7,448 | Next.js 15 App Router War Room UI, BFF auth/proxy routes, `/login`, Cytoscape.js graph, safe `react-markdown` notice viewer + print CSS, typed REST/WS clients |
| `tests/` | 34 | 6,680 | Unit, integration, security (prompt injection, XSS, Sprint 1 P0 hardening), and full 3-case E2E tests (`195` total passing tests) |
| `.github/` | 1 | 66 | GitHub Actions CI workflow (`.github/workflows/ci.yml`) |
| **Total** | **210** | **38,728** | **Zero `TODO`/`FIXME` placeholders** |

---

## 3. Visual Walkthrough — Every Page, Tab, Option & Control (20 Screenshots)

All 20 screenshots below were captured fresh at `1440×900` dark theme by [`scripts/capture_docs_screenshots.py`](scripts/capture_docs_screenshots.py) against the live `v1.0` FastAPI backend and Next.js 15 standalone production build (**`0` console errors, `0` hydration warnings**). Responsive `1280×800` layouts were also verified with **`0` horizontal overflow failures**.

### 3.1 Officer Sign-In Portal (`/login`)

Introduced in `v1.0` (`P0-2` / `P0-5`): authenticates officers through the Next.js BFF route (`POST /api/auth/login`) storing a JWT inside an `HttpOnly; SameSite=Strict` session cookie (`Secure` in `production`). Local pilot accounts are provisioned exclusively via `LOCAL_OFFICER_BOOTSTRAP_*` env vars or admin API (`POST /api/v1/auth/officers`) using salted `scrypt` password hashes — zero hardcoded credentials exist in source.

![Officer Sign-In Portal](docs/screenshots/02_login_portal.png)

### 3.2 Overview & Evidence Intake (`/`)

Clean operational 2-zone workspace with zero demo clutter on `/`:
- **Top KPI Strip:** Active Cases, Linked Syndicates, Awaiting Officer Approval, Ledger Integrity.
- **Operational Intake Panel:**
  - Drag-and-drop **`.apk` / `.pdf` / Screenshot (`.png`/`.jpg`/`.webp`)** dropzone with instant client-side WebCrypto SHA-256 preview and bounded `1 MiB` streaming backend upload (`HTTP 413 FILE_TOO_LARGE`).
  - Right-hand tabs: **`Phishing URL`**, **`Direct IOC`**, and **`Complaint Text`**.
  - First-class SQL-indexed metadata fields: **`Case Title`**, **`Investigating Unit`**, **`Priority`** (`critical` | `high` | `normal` | `low`), and **`Officer ID`** (read-only JWT-bound when signed in).
- **Active Investigations & Syndicate Queue:** Filterable/sortable by status, investigating unit, and priority.

![Overview and Evidence Intake — Empty Operational State](docs/screenshots/01_overview_empty.png)

Populated queue after running all 3 synthetic training cases into **`SYNDICATE-DEMO-01`**:

![Overview and Evidence Intake — Populated Syndicate Queue](docs/screenshots/07_overview_populated.png)

### 3.3 Adapters, Diagnostics & Training Sandbox (`/settings`)

Displays live non-secret system telemetry (`zero secret values exposed`):
- **LLM Router Card:** `Provider`, `Model`, `OCR Backend`, and **`PDF Renderer`** (`WeasyPrint` or `ReportLab (fallback)` in amber).
- **Persistence & Graph Card:** `Graph Backend`, **`Ledger / WS Fanout`** (`sqlite / memory` or `redis`), **`Ed25519 Anchor`** (`Verified` / `MISMATCH` / `Key Ready` / `Ephemeral`), and `Max Pivot Depth`.
- **Security & Compliance Card:** **`MCP Transport`** (`http` in emerald or `in_process` in amber), **`HITL Gates`** (`Enabled (per-hop)`), `Docker Sandbox`, and **`Auth / RBAC`** (`JWT + RBAC Enforced` / `Local Demo Mode`).
- **Plug-and-Play FastMCP Adapter Matrix:** Shows every registered adapter, server, Protocol interface, mode badge (`LIVE`, `MOCK`, `DEMO FIXTURE`, `UNCONFIGURED`), legal authority requirement (`Sec 94 BNSS Req.`), and configured env-var *names* (never values).

![Settings Diagnostics and FastMCP Adapter Matrix](docs/screenshots/03_settings_v1_diagnostics.png)

Collapsed **`Training & Simulation Sandbox`** accordion (visible strictly when `EXECUTION_MODE=demo`) expanded to launch the harmless 3-case syndicate pack:

![Settings Expanded Training and Simulation Sandbox](docs/screenshots/04_settings_sandbox_expanded.png)

### 3.4 Live Investigation War Room & Per-Hop HITL Gates (`/cases/[caseId]`)

Split-pane real-time execution view:
- **Left Pane (`xl:col-span-8`):**
  - 7-stage **`PipelineStepper`** (compact labels below `2xl` to eliminate `1280px` truncation: `Intake`, `RE Lab`, `Gate 1`, `OSINT`, `Graph`, `Gate 2`, `Action`).
  - Filterable WebSocket telemetry stream (`ALL`, `TOOLS`, `HITL`, `FIREWALL`, `GRAPH & ACTION`) using **single-use 30s opaque `?ticket=`** auth, `?last_seq=` replay, expandable escaped raw JSON envelopes, and ledger `TX` hash copy pills.
  - Smart polling stops automatically on terminal states (`completed`, `failed`, `cancelled`) and pauses when `document.hidden === true`.
  - When a case is recovered as `partial` after a server restart (`P1-6`), a **`Resume from Checkpoint`** button appears in the header.
- **Right Pane (`xl:col-span-4`):**
  - High-contrast amber **`HitlApprovalBanner`** with checkbox item selection, **Anti-Canary Pivot Scope** radio toggle (`Selected hop only` default vs explicit `Authorize passive follow-up hops up to max depth`), JWT-bound read-only officer badge field, rationale input, and `Approve & Resume` / `Approve Selected` / `Skip` actions.
  - Live IOC Ticker & top Weakest OPSEC Link preview.

![Live War Room paused at HITL Gate 1 with Anti-Canary Scope](docs/screenshots/05_war_room_hitl_gate1.png)

![Live War Room paused at HITL Gate 2 with Expanded Event Envelope](docs/screenshots/06_war_room_hitl_gate2.png)

### 3.5 Attribution & Syndicate Knowledge Graph (`/cases/[caseId]/graph`)

Interactive **Cytoscape.js** canvas with:
- Scope toggle: **`Case Ego`** vs **`Global Gang`** (cluster-wide view).
- Layout switcher: **`Force`**, **`Concentric`**, **`Breadthfirst`**.
- Live node search (`Find node / UPI / IP…`), collapsible **`Legend`**, **`Hide CDN Supernodes`** filter, **`OPSEC Path`** shortest-path highlight, **`PNG`** (`2×`) export, zoom/fit controls, and slide-over **Node Evidence Drawer** with 1-click hash/IOC copy.
- Amber target ring marks the cluster's #1 **Weakest OPSEC Link**.

![Interactive Syndicate Graph — Force Layout](docs/screenshots/08_graph_force_full.png)

![Interactive Syndicate Graph — OPSEC Path Highlight and Search](docs/screenshots/09_graph_opsec_search.png)

![Interactive Syndicate Graph — Concentric Layout with Legend Collapsed](docs/screenshots/10_graph_concentric.png)

### 3.6 Reverse-Engineering, OCR, OSINT & Firewall Inspector (`/cases/[caseId]/forensics`)

5-tab technical forensics inspector:

1. **APK Analysis Tab:** Permission risk matrix (`critical`/`high`/`medium`/`low`), X.509 signing certificate metadata, hardcoded C2 URLs/IPs, masked Telegram bot tokens (`SHA-256`), Firebase DB URLs, developer build paths, obfuscation markers, DEX entropy / commercial packer status, native `.so` exports, and YARA matches.

![Forensics — APK Analysis Tab](docs/screenshots/11_forensics_apk.png)

2. **OSINT Pivot Log Tab:** Groups executed pivots by depth (`PIVOT DEPTH 0`, `PIVOT DEPTH 1`, …), showing exact `provider_mode` badges (`DEMO FIXTURE`, `MOCK`, `LIVE`), latency, output SHA-256, and wired `osint_virustotal_lookup` / `osint_urlscan_search` / `osint_abuseipdb_check` calls.

![Forensics — OSINT Pivot Log Tab](docs/screenshots/12_forensics_osint.png)

3. **Web Detonation Tab (`DEMO-2026-002`):** HTTP redirect chain, intercepted XHR/Fetch endpoints, TLS cert metadata, Favicon MMH3 hash, tracker IDs, YARA matches, and sandbox screenshot preview.

![Forensics — Web Detonation Tab](docs/screenshots/13_forensics_web.png)

4. **Injection Firewall Tab:** Surfaces every neutralized adversarial prompt-injection attempt detected inside APKs, PDFs, phishing DOMs, or OCR screenshots, with original byte count, flags, and `<untrusted_artifact>` wrapper excerpt.

![Forensics — Prompt-Injection Firewall Tab](docs/screenshots/14_forensics_firewall.png)

5. **Screenshot OCR Tab (`DEMO-2026-003`):** Shows extracted `UTR` numbers (12-digit), `UPI IDs`, phone numbers, URLs, sanitized text, and OCR engine/mode badge.

![Forensics — Screenshot OCR Tab](docs/screenshots/15_forensics_ocr.png)

### 3.7 Unmasking Plan, Legal Notices & Exports (`/cases/[caseId]/action-plan`)

- **Export Bar:** 1-click **`PDF (BSA Sec 63)`**, **`Evidence JSON`**, and **`STIX 2.1 Bundle`** downloads (with RFC 5987 safe `Content-Disposition` headers and `120s` `AbortController` timeouts).
- **Simulated-Evidence Warning Banner:** Automatically shown whenever mock or demo-fixture citations contributed to the hypothesis.
- **Attribution Hypothesis Ring (`0–100`) & Weakest OPSEC Link Spotlight** with verified `tool_call_id` citation pills.
- **Ranked "Next-Best-Lead" Action Plan:** Preserves **per-node `provider_mode` fidelity** (`P1-8`) on every row rather than flattening the whole table to a single global mode.

![Action Plan, OPSEC Spotlight, Ranked Leads and Export Bar](docs/screenshots/16_action_plan_exports.png)

- **Draft BNSS Section 94 Legal Notice Viewer (`P3-2`):**
  - Renders notices safely via **`<ReactMarkdown skipHtml>`** (raw HTML XSS disabled) with a **`Preview`** / **`Raw MD`** toggle.
  - **`Print / Save Notice`** button invokes `window.print()` with clean `@media print` CSS preserving the **`DRAFT — REQUIRES INVESTIGATING OFFICER APPROVAL`** watermark.
  - Officer Sign-Off form binds `officer_name`, `badge_id`, and `station_name` read-only from the verified JWT when authenticated.

![BNSS Section 94 Draft Legal Notice — Safe Markdown Preview](docs/screenshots/17_legal_notice_preview.png)

![BNSS Section 94 Draft Legal Notice — Raw Markdown Source](docs/screenshots/18_legal_notice_raw.png)

### 3.8 Immutable Audit Ledger (`/ledger`) & Quick-Jump Palette (`⌘K`)

- **Audit Ledger (`/ledger`):** Displays the append-only SHA-256 hash-chained log (`seq_id`, event type, actor, input/output SHA-256, `prev_hash` → `entry_hash`) with **`Verify Full Hash Chain`** button validating every entry from genesis `seq #1`.

![Immutable Audit Ledger](docs/screenshots/19_audit_ledger.png)

- **Quick-Jump Command Palette (`⌘K` / `Ctrl+K`):** Native `<dialog>` overlay jumping directly to any case War Room, graph, forensics tab, action plan, ledger, or settings screen.

![Quick-Jump Command Palette](docs/screenshots/20_command_palette.png)

---

## 4. LangGraph 5-Agent Orchestration & Per-Hop HITL Gates

Implemented in `backend/adhiksha/agents/`:

1. **`intake_agent.py`:** Validates vaulted artifacts (`.apk`, `.pdf`, images, URLs, IOCs, FIR text), invokes **`pdf_extractor.py`** (`pypdf` with `100`-page / `250k`-char caps + firewall wrapping) and **`image_ocr.py`** (`tesseract` / vision / demo fallback), logs `OCR_EXTRACT` and `INTAKE` to the immutable ledger, classifies cybercrime modus operandi, and routes to `re_agent` (or directly to `osint_approval_gate` when no APK/URL is present).
2. **`re_agent.py`:** Dispatches `mcp_apk_re` (7 static tools including DEX entropy & commercial packer detection) and `mcp_web_re` (5 sandboxed web tools). Wraps all untrusted text through the Prompt-Injection Firewall and surfaces **all** APK tool errors and packer detections as structured `DataGapItem`s (`P1-9`).
3. **HITL Gate #1 (`osint_approval_gate`):** Native LangGraph `interrupt()` persisted in `checkpoints.db` via `AsyncSqliteSaver` with an explicit `JsonPlusSerializer` allowlist. In `v1.0`, **`HITL_REQUIRE_PER_HOP=true`** enforces **anti-canary protection (`P1-1`)**: unless the officer explicitly selects `up_to_max_depth`, `route_osint_pivot_loop` pauses again before querying newly discovered depth 1+ IOCs.
4. **`osint_agent.py`:** Runs bounded pivot loops (`MAX_PIVOT_DEPTH`, `MAX_OSINT_QUERIES_PER_CASE`) across `mcp_osint_free` (including newly wired **`osint_urlscan_search`**, **`osint_virustotal_lookup`** incl. `APK_SHA256`, and **`osint_abuseipdb_check`**) and `mcp_govt_adapters`.
5. **`graph_agent.py`:** Performs 15-node / 7-edge entity resolution, excludes CDN/debug-cert supernodes, executes community detection (`SYNDICATE-*`), and computes 4-factor Weakest OPSEC Link scores.
6. **HITL Gate #2 (`legal_notice_approval_gate`):** Officer approves drafting BNSS Section 94 templates or skips for report-only output.
7. **`action_agent.py`:** Synthesizes verified attribution hypotheses, per-node `provider_mode`-accurate `RankedLead`s (`P1-8`), watermarked draft BNSS Section 94 notices, BSA 2023 Sec 63(4)(c) PDF/JSON reports, and strict OASIS STIX 2.1 bundles.

**Restart Recovery (`P1-6` & `P1-7`):** On FastAPI lifespan startup, `runner.recover_orphaned_cases()` transitions any orphaned `running`/`queued` cases to `partial` with a ledger `ERROR` entry (`server_restart_recovery`) so operators can resume cleanly via `POST /api/v1/cases/{case_id}/recover-resume`. On completion, `_persist_snapshot()` syncs final `status`, `attribution_score`, and `primary_syndicate_id` back onto the `case:{case_id}` graph node.

---

## 5. All 4 FastMCP Servers & 28 Tool Contracts

Every tool returns a standardized `ToolEnvelope` (`tool_call_id`, `tool_name`, `provider_mode`, `tainted`, `duration_ms`, `raw_output_sha256`, `data`, `warnings`, `error`, `error_code`) and logs an immutable `TOOL_CALL` ledger entry.

| MCP Server | Port | Tools | Notes |
| :--- | :---: | :---: | :--- |
| **`mcp_apk_re`** | `8101` | 7 | Static-only (`apk_re_net` internal, `:ro` vault). Includes zip-bomb/ZipSlip guards, `jadx`/`androguard` fallback, DEX entropy & commercial packer detector (`Jiagu/360`, `SecNeo/Bangcle`, `DexGuard`, `Ijiami`, `Tencent Legu`, `Baidu Protect`, `AliProtect/Mobisec`, `NetEase Yidun`, `Encrypted Asset Loader`), `FridaUnpackerStub` Protocol, native `.so` inspection (+ Ghidra stub), YARA kit fingerprinting. |
| **`mcp_web_re`** | `8102` | 5 | Isolated ephemeral Playwright + SSRF-enforcing HTTP/CONNECT egress proxy (`sandbox_egress_net`). Redirect chain, DOM snapshot, screenshot, XHR/Fetch capture, TLS cert, Favicon MMH3, static JS/tracker extraction, YARA. Fails closed (`SANDBOX_UNAVAILABLE`) in `live` mode. |
| **`mcp_osint_free`** | `8103` | 9 | RDAP/WHOIS, DNS/`crt.sh`, ASN/Geo, `osint_urlscan_search`, `osint_virustotal_lookup` (`DOMAIN`/`IP`/`APK_SHA256`), `osint_abuseipdb_check`, GitHub/paste code leaks, BTC/ETH/TRC-20 crypto tracing, gated passive Telegram `getMe`. |
| **`mcp_govt_adapters`** | `8104` | 7 | Plug-and-play `Protocol` interfaces + explicit mock/unconfigured fallbacks: Shodan/Censys, Passive DNS, Bank/UPI Mule Trail & KYC, Telecom CDR/IPDR, I4C/CFCFRMS Suspect Registry, capability listing. |

---

## 6. Knowledge Graph Ontology, Clustering & OPSEC Scoring

- **15 Node Labels:** `Case`, `APK`, `SigningCert`, `URL`, `Domain`, `IP`, `SSLCert`, `FirebaseDB`, `TelegramBot`, `PhoneNumber`, `UPI_ID`, `BankAccount`, `CryptoWallet`, `Alias`, `SyndicateCluster`.
- **7 Edge Labels:** `CONTAINS_IOC`, `SIGNED_BY`, `COMMUNICATES_WITH`, `HOSTED_ON`, `SHARES_INFRA`, `TRANSFERS_TO`, `LINKED_TO_CASE`.
- **Dual Backend:** `SQLite + NetworkX` (zero-config default) or `Neo4j 5.25` (`--profile neo4j`, `GRAPH_BACKEND=neo4j|auto`).
- **Supernode Exclusion:** Suppresses Cloudflare/shared CDN IPs, Android debug signing certs, and high-degree public hubs to avoid false syndicate merges.
- **4-Factor Weakest OPSEC Link Scorer:** Deterministically ranks candidate nodes using jurisdiction tier (`indian_domestic` > `friendly_treaty` > `offshore_bulletproof` > `decentralized`), entity uniqueness, cross-case degree, and unmasking value (e.g., domestic Layer-1/Layer-2 bank accounts and SIM KYC outrank offshore bulletproof IPs).

---

## 7. Security, Isolation, Auth/RBAC & Prompt-Injection Firewall

- **Authentication & RBAC (`backend/adhiksha/security/auth.py`):**
  - `AUTH_MODE=required|optional` (forced `required` in `live`/`production`).
  - Local `OfficerStore` with salted `scrypt` password hashes + HS256 JWT (`JWT_SECRET_KEY >= 32 chars`).
  - Optional enterprise OIDC verifier (`OIDC_ISSUER_URL`, `OIDC_JWKS_URL`, `OIDC_AUDIENCE`, `OIDC_ROLE_CLAIM`).
  - 4-tier roles: `viewer` → `investigator` → `supervisor_approver` → `admin`.
- **Next.js BFF Proxy (`frontend/src/app/api/proxy/[...path]/route.ts`):**
  - Strips path traversal (`..`/`.`), restricts upstream strictly to `/api/v1/*`, injects `Authorization: Bearer <HttpOnly cookie JWT>` server-side, and forwards security headers (`content-disposition`, `content-security-policy`, `x-content-type-options`).
- **Single-Use WebSocket Tickets (`ws_stream.py`):**
  - `POST /api/v1/ws-ticket` issues 30s single-use opaque tickets scoped to a single `case_id`. Legacy `?token=` is disabled when `AUTH_MODE=required` or `ADHIKSHA_ENV=production`.
- **Upload & Download Safety:**
  - `1 MiB` chunked streaming upload into temp staging file, aborting with `HTTP 413 FILE_TOO_LARGE` the instant cumulative bytes exceed `APK_MAX_UPLOAD_MB` / `IMAGE_MAX_UPLOAD_MB`, then `0440` vault commit (`EvidenceVault.put_staged_file()`).
  - RFC 5987 safe `Content-Disposition` encoding (`safe_content_disposition()`) strips CRLF, control chars, quotes, backslashes, and semicolons.
- **Prompt-Injection Firewall:** Wraps untrusted strings from APKs, PDFs, DOMs, and OCR screenshots in `<untrusted_artifact>` tags, detects/flags override/spoofing/escape attempts, and redacts secrets before any LLM prompt, log, graph node, or export.
- **Circuit Breaker & Bounded Retries (`mcp_client.py`):** Per-server `ServerCircuitBreaker` (`5` consecutive failures → `30s` cooldown returning `CIRCUIT_OPEN`), max `2` retries with exponential backoff + jitter on transient timeouts/`429`/`5xx`.

---

## 8. Immutable Audit Ledger, Ed25519 Anchors, Evidence Vault & Exports

- **Hash-Chained Ledger:** Append-only SQLite WAL (`storage/ledger.db`) or PostgreSQL table protected by `BEFORE UPDATE` / `BEFORE DELETE` abort triggers.
- **Ed25519 Checkpoint Anchors (`backend/adhiksha/ledger/anchors.py`):** Signs `seq_id|head_hash|anchored_at_utc` using `LEDGER_SIGNING_KEY_B64` or `LEDGER_SIGNING_KEY_PATH` (`0600`). Supports historical key rotation via `LEDGER_PUBLIC_KEYRING_JSON` and optional append-only JSONL mirroring (`LEDGER_ANCHOR_MIRROR_PATH`). `verify_latest_anchor()` verifies both the signature and that the live ledger contains the exact anchored `entry_hash` at `seq_id` — catching **full SQLite file replacement** attacks.
- **Exports:**
  - **PDF (`report_pdf`):** 9-section BSA 2023 Section 63(4)(c) packet + SVG graph snapshot (`WeasyPrint` primary with logged `WARNING` fallback to `ReportLabRenderer`; active engine exposed via `pdf_renderer_active`).
  - **Evidence JSON (`report_json`):** Canonical structured packet matching the PDF and ledger head hash.
  - **STIX 2.1 Bundle (`report_stix`):** `application/stix+json;version=2.1`; uses strict **`[x-adhiksha-entity:value = '<escaped>']`** fallback (`P1-4`) and stamps `simulated-demo` when synthetic.

---

## 9. Complete REST, WebSocket & BFF API Reference

### FastAPI Backend (`38` HTTP + `1` WebSocket = `39` endpoints)

| Group | Method | Path | Role / Auth |
| :--- | :---: | :--- | :--- |
| **System** | `GET` | `/api/v1/health` | Public (returns `pdf_renderer_active`, `ws_fanout_backend`, `ledger_anchor_valid`, `mcp_circuit_states`) |
| **System** | `GET` | `/api/v1/adapters` | `viewer+` |
| **System** | `GET` | `/api/v1/config/runtime` | `viewer+` |
| **Auth** | `POST` | `/api/v1/auth/login` | Public (local `scrypt` → HS256 JWT) |
| **Auth** | `GET` | `/api/v1/auth/me` | Authenticated |
| **Auth** | `GET` / `POST` | `/api/v1/auth/officers` | `admin` |
| **WS** | `POST` | `/api/v1/ws-ticket` | `viewer+` (issues 30s single-use `case_id`-scoped ticket) |
| **WS** | `WS` | `/ws/cases/{case_id}/stream?ticket=...&last_seq=0` | Ticket (or demo) |
| **Cases** | `GET` | `/api/v1/cases` | `viewer+` (supports `status`, `unit`, `priority`, `sort_by`, `include_archived`) |
| **Cases** | `POST` | `/api/v1/cases` | `investigator+` |
| **Cases** | `POST` | `/api/v1/cases/upload` | `investigator+` (bounded `1 MiB` streaming, `HTTP 413`) |
| **Cases** | `POST` | `/api/v1/cases/demo/{fixture_id}` | `investigator+` (`EXECUTION_MODE=demo`) |
| **Cases** | `POST` | `/api/v1/cases/demo/load-all-syndicate` | `investigator+` (`EXECUTION_MODE=demo`) |
| **Cases** | `GET` / `DELETE` | `/api/v1/cases/{case_id}` | `viewer+` / `supervisor_approver+` |
| **Cases** | `POST` | `/api/v1/cases/{case_id}/run` | `investigator+` |
| **Cases** | `POST` | `/api/v1/cases/{case_id}/recover-resume` | `investigator+` (resumes `partial` post-restart cases) |
| **Cases** | `POST` | `/api/v1/cases/{case_id}/resume` | `supervisor_approver+` (HITL Gate #1/#2 + `osint_hop_approval_scope`) |
| **Cases** | `POST` | `/api/v1/cases/{case_id}/cancel` | `investigator+` |
| **Forensics** | `GET` | `/api/v1/cases/{case_id}/iocs` | `viewer+` |
| **Forensics** | `GET` | `/api/v1/cases/{case_id}/re-report` | `viewer+` |
| **Forensics** | `GET` | `/api/v1/cases/{case_id}/osint-pivots` | `viewer+` |
| **Forensics** | `GET` | `/api/v1/cases/{case_id}/artifacts/{artifact_id}/download` | `viewer+` (RFC 5987 safe header) |
| **Graph** | `GET` | `/api/v1/graph/cases/{case_id}` | `viewer+` |
| **Graph** | `GET` | `/api/v1/graph/global` | `viewer+` |
| **Graph** | `GET` | `/api/v1/graph/nodes/{node_id}` | `viewer+` |
| **Graph** | `GET` | `/api/v1/syndicates` | `viewer+` |
| **Graph** | `GET` | `/api/v1/syndicates/{cluster_id}` | `viewer+` |
| **Reports** | `GET` | `/api/v1/cases/{case_id}/action-plan` | `viewer+` |
| **Reports** | `GET` | `/api/v1/cases/{case_id}/legal-notices` | `viewer+` |
| **Reports** | `POST` | `/api/v1/cases/{case_id}/legal-notices/{notice_id}/approve` | `supervisor_approver+` (JWT-bound ledger sign-off) |
| **Reports** | `GET` | `/api/v1/cases/{case_id}/report/{pdf|json|stix}` | `viewer+` (RFC 5987 safe header) |
| **Ledger** | `GET` | `/api/v1/ledger/cases/{case_id}` | `viewer+` |
| **Ledger** | `GET` | `/api/v1/ledger/verify` | `viewer+` (hash chain + Ed25519 anchor status) |
| **Ledger** | `GET` | `/api/v1/ledger/anchors` | `viewer+` |
| **Ledger** | `POST` | `/api/v1/ledger/anchors/sign` | `supervisor_approver+` |

### Next.js App Router BFF Endpoints (`4` routes)
- `POST /api/auth/login` — Exchanges username/password for backend JWT, sets `HttpOnly; SameSite=Strict` cookie (`adhiksha_session`).
- `POST /api/auth/logout` — Clears session cookie.
- `GET /api/auth/me` — Returns current officer profile without exposing raw JWT to browser JS.
- `GET|POST|PUT|PATCH|DELETE /api/proxy/api/v1/[...path]` — Server-side streaming proxy attaching `Authorization: Bearer <cookie>`.

---

## 10. Configuration Reference (`.env`)

Authoritative settings live in [`backend/adhiksha/config.py`](backend/adhiksha/config.py) and [`.env.example`](.env.example):
- **Runtime & Auth:** `ADHIKSHA_ENV`, `EXECUTION_MODE` (`demo`|`live`), `AUTH_MODE` (`optional`|`required`), `JWT_SECRET_KEY` (≥32 chars in `required` mode), `JWT_ACCESS_TOKEN_TTL_MINUTES`, `OIDC_ISSUER_URL`, `OIDC_JWKS_URL`, `OIDC_AUDIENCE`, `OIDC_ROLE_CLAIM`, `LOCAL_OFFICER_BOOTSTRAP_USER`, `LOCAL_OFFICER_BOOTSTRAP_PASSWORD`, `LOCAL_OFFICER_BOOTSTRAP_BADGE`, `LOCAL_OFFICER_BOOTSTRAP_NAME`, `WS_TICKET_TTL_SECONDS`, `LEGACY_WS_API_KEY_ALLOWED`, `CORS_ALLOWED_ORIGINS`, `OFFICER_DEFAULT_UNIT`
- **FastMCP Transport & Isolation:** `MCP_TRANSPORT` (`in_process`|`http`), `ALLOW_IN_PROCESS_MCP_DEV`, `MCP_APK_RE_URL`, `MCP_WEB_RE_URL`, `MCP_OSINT_FREE_URL`, `MCP_GOVT_ADAPTERS_URL`, `MCP_SHARED_VAULT_MOUNT`, `MCP_HTTP_TIMEOUT_SECONDS`
- **LLM Router:** `LLM_PROVIDER` (`mock_deterministic`|`ollama`|`vllm`|`gemini`|`openai`|`anthropic`), `LLM_MODEL`, `LLM_MODEL_INTAKE`, `LLM_MODEL_RE_SYNTH`, `LLM_MODEL_ACTION`, `LLM_TEMPERATURE`, `LLM_TIMEOUT_SECONDS`, `OLLAMA_BASE_URL`, `VLLM_BASE_URL`, `VLLM_API_KEY`, `GEMINI_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`
- **Graph, Ledger & Anchors:** `GRAPH_BACKEND` (`auto`|`neo4j`|`sqlite_networkx`), `NEO4J_URI`, `NEO4J_USER`, `NEO4J_PASSWORD`, `LEDGER_BACKEND` (`sqlite`|`postgres`), `LEDGER_POSTGRES_DSN`, `LEDGER_SIGNING_KEY_PATH`, `LEDGER_SIGNING_KEY_B64`, `LEDGER_PUBLIC_KEYRING_JSON`, `LEDGER_ANCHOR_MIRROR_PATH`, `STORAGE_ROOT`
- **WS Fanout:** `WS_FANOUT_BACKEND` (`memory`|`redis`), `REDIS_URL`
- **Sandboxing, OCR & HITL:** `SANDBOX_RUNTIME`, `APK_MAX_UPLOAD_MB` (`100`), `IMAGE_MAX_UPLOAD_MB` (`15`), `MAX_PIVOT_DEPTH` (`3`), `MAX_OSINT_QUERIES_PER_CASE` (`60`), `MAX_AGENT_STEPS` (`40`), `EGRESS_PROXY_URL`, `DEMO_PHISH_SERVER_URL`, `OCR_BACKEND`, `HITL_ENABLED` (`true`), `HITL_AUTO_APPROVE_DEMO` (`false`), `HITL_REQUIRE_PER_HOP` (`true`)
- **Optional OSINT / Govt Keys:** `ENABLE_LIVE_TELEGRAM_PASSIVE_CHECK`, `VT_API_KEY`, `ABUSEIPDB_API_KEY`, `URLSCAN_API_KEY`, `GITHUB_TOKEN`, `ETHERSCAN_API_KEY`, `TRONGRID_API_KEY`, `SHODAN_API_KEY`, `CENSYS_API_ID`, `CENSYS_API_SECRET`, `GHIDRA_MCP_URL`, `FRIDA_MCP_URL`, `GOVT_ADAPTERS_CONFIG`

---

## 11. Deployment, CI/CD & Verification

```bash
# Install backend + frontend dependencies
make install

# Build production War Room frontend (tsc + eslint + next build standalone)
make frontend-build

# Local zero-config launch (FastAPI :8000 + Next.js standalone :3000)
./scripts/run_adhiksha.sh

# Full containerized stack (isolated HTTP FastMCP workers + egress proxy)
docker compose --profile core up --build

# Optional Neo4j 5.25 graph backend and/or Redis multi-worker WS fanout
docker compose --profile core --profile neo4j --profile redis up --build

# Full automated verification suite
make lint && make typecheck && make compose-check && make test && make frontend-build

# Regenerate all 20 documentation screenshots (auto-boots temp servers & cleans up)
.venv/bin/python scripts/capture_docs_screenshots.py
```

Automated CI runs `ruff`, `mypy`, `pytest`, `tsc --noEmit`, `eslint`, `next build`, and `docker compose --profile core --profile neo4j --profile redis config --quiet` on every push and PR via [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

*For the full resolved hardening audit log and deferred enterprise roadmap items, see [`IMPROVEMENT.md`](IMPROVEMENT.md).*
