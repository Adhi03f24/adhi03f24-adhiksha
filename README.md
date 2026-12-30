# PROJECT ADHIKSHA `v1.0`

[![CI](https://github.com/Adhi03f24/adhi03f24-adhiksha/actions/workflows/ci.yml/badge.svg)](https://github.com/Adhi03f24/adhi03f24-adhiksha/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v1.0.0-22d3ee)](https://github.com/Adhi03f24/adhi03f24-adhiksha/releases/tag/v1.0.0)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL%20v3-blue.svg)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/python-3.11%2B-3776ab)](pyproject.toml)
[![Next.js 15](https://img.shields.io/badge/next.js-15-0f172a)](frontend/package.json)

**Autonomous Digital Investigation, Hunter & Intelligence Knowledge-graph System for Holistic Attribution**

![ADHIKSHA War Room — Active Investigations & Syndicate Queue](docs/screenshots/07_overview_populated.png)

**ADHIKSHA `v1.0`** is a **hardened, local-first, multi-officer, court-defensible cybercrime investigation platform** built for Cyber Crime Police / Cyber Cells (aligned with Indian statutory workflows such as **Kerala Police Cyberdome**, **MHA I4C / CFCFRMS**, **BNSS 2023 Section 94**, and **BSA 2023 Section 63**, while remaining globally extensible through plug-and-play FastMCP adapters).

From a single seed artifact — a malicious **Android APK**, **phishing URL**, **PDF FIR / bank statement**, **WhatsApp / fake-UPI screenshot**, **UPI ID**, **12-digit UTR**, **phone number**, **crypto wallet**, or **complaint text** — ADHIKSHA preserves SHA-256 chain-of-custody hashes via **bounded streaming uploads (`HTTP 413`)**, reverse-engineers artifacts inside **isolated FastMCP worker containers**, enforces **per-officer JWT/OIDC RBAC via an `HttpOnly` BFF proxy**, pauses at **per-hop anti-canary HITL approval gates**, pivots across wired OSINT & agency adapters, clusters linked cases into criminal syndicates, pinpoints the **Weakest OPSEC Link**, and generates court-ready **PDF (BSA Sec 63)**, **Evidence JSON**, and **strict OASIS STIX 2.1** threat-intel bundles anchored with **Ed25519 signed ledger checkpoints**.

> **Documentation Suite (`v1.0.0`):**
> - **[`FULL_DOCUMENTATION.md`](FULL_DOCUMENTATION.md)** — Complete operator & engineering manual with **20 fresh screenshots** of every page, tab, option, auth portal, API endpoint (`38` REST + `1` WS + `4` BFF), all `28` MCP tools, ontology, and `.env` reference.
> - **[`IMPROVEMENT.md`](IMPROVEMENT.md)** — Complete audit log (`P0`–`P3` + `v1.1-1`–`v1.1-9` all resolved) and deferred enterprise roadmap items.

---

## Features at a Glance (`v1.0`)

| Capability | What It Does |
| :--- | :--- |
| **Multi-Modal Evidence Intake** | Drag-and-drop `.apk`, `.pdf` (**`pypdf` text/IOC extractor** for FIRs & bank statements with `100`-page/`250k`-char caps and scanned-PDF warning), or screenshots (`.png`/`.jpg`/`.webp` with local **Tesseract OCR + Vision fallback** extracting UPI IDs, 12-digit UTRs, phones & URLs). Uses **bounded `1 MiB` chunked streaming uploads (`HTTP 413`)** + client-side WebCrypto SHA-256 + SQL-indexed `Investigating Unit` & `Priority` columns. |
| **Isolated FastMCP Transport (`P0-1`)** | `MCP_TRANSPORT=http` (enforced in `live` mode) dispatches all 4 FastMCP servers over streamable-HTTP RPC with internal `apk_re_net` (`internal: true`), `:ro` vault mounts, fail-closed `MCP_WORKER_UNAVAILABLE`, **bounded exponential backoff + jitter**, and **per-server `ServerCircuitBreaker`** (`CIRCUIT_OPEN`). |
| **Per-Officer Auth, RBAC & BFF Proxy (`P0-2`, `P0-5`)** | Dedicated **`/login`** portal backed by Next.js App Router **BFF proxy (`/api/proxy/api/v1/*`)** and `HttpOnly; SameSite=Strict` session cookies (**zero API keys in client JS bundles**). Uses **single-use 30s opaque WS tickets**, salted `scrypt` local `OfficerStore`, HS256 JWT or enterprise OIDC JWKS, 4-tier RBAC (`viewer`, `investigator`, `supervisor_approver`, `admin`), and JWT-bound ledger `actor_id` non-repudiation. |
| **Static APK RE & Packer Detection (`mcp_apk_re`)** | 7 static-only tools: zip-bomb & ZipSlip guards, `AndroidManifest` permission risk matrix, X.509 signing cert inspection, `jadx` + `androguard` fallback, **DEX entropy + commercial packer detection** (`Jiagu/360`, `SecNeo/Bangcle`, `DexGuard`, `Ijiami`, `Tencent Legu`, `Baidu Protect`, `AliProtect/Mobisec`, `NetEase Yidun`, `Encrypted Asset Loader`) + **`FridaUnpackerStub` Protocol**, ELF `.so` inspection (+ Ghidra stub), YARA kit fingerprinting, and structured `DataGapItem` error reporting. |
| **Dynamic Web Detonation (`mcp_web_re`)** | 5 tools inside isolated ephemeral Playwright + SSRF-enforcing HTTP/CONNECT egress proxy: redirect chain, DOM snapshot, screenshot capture, intercepted XHR/Fetch endpoints, TLS cert, Shodan-compatible **Favicon MMH3 hash**, static JS/tracker extraction (no `eval`), YARA matching. Fails closed (`SANDBOX_UNAVAILABLE`) in `live` mode. |
| **Prompt-Injection Firewall** | Neutralizes adversarial strings inside APKs, PDFs, phishing DOMs, and OCR screenshots (`instruction_override`, `role_override`, `fake_verdict_spoof`, `delimiter_escape_attempt`). Masks raw Telegram bot tokens and embedded API keys to `SHA-256`. |
| **Wired OSINT & Agency Adapters (`P1-2`)** | 9 free/optional-key OSINT tools (`RDAP`, `DNS/crt.sh`, `ASN/Geo`, **`osint_urlscan_search`**, **`osint_virustotal_lookup` incl. `APK_SHA256`**, **`osint_abuseipdb_check`**, GitHub/paste leaks, BTC/ETH/TRC-20 tracing, gated passive Telegram `getMe`) + 7 plug-and-play government/enterprise adapters (`Shodan/Censys`, Passive DNS, Bank/UPI mule trail, TSP CDR/IPDR, I4C registry). |
| **Per-Hop Anti-Canary HITL Gates (`P1-1`)** | LangGraph native `interrupt()` pauses before external OSINT (`depth_0_only` anti-canary safe default vs explicit `up_to_max_depth` scope) and before drafting legal notices. Includes **restart recovery** (`partial` → **`Resume from Checkpoint`**). |
| **Knowledge Graph & Syndicate Clustering** | Dual backend (**SQLite + NetworkX** default, optional **Neo4j 5.25**). 15 node types, 7 edge types, CDN/debug-cert supernode exclusion, community detection (`SYNDICATE-*`), **4-factor Weakest OPSEC Link scoring**, final `Case` node sync, and **per-node `provider_mode` fidelity** on `RankedLead`s. |
| **Interactive War Room UI (Next.js 15)** | Palantir/Falcon obsidian aesthetic verified at **`1280×800` & `1440×900`** (`0` overflow, `0` console/hydration errors): smart terminal/hidden-tab polling, `AbortController` timeouts (`20s`/`120s`), Cytoscape.js Graph (`Force`/`Concentric`/`Breadthfirst`, search, collapsible legend, PNG export), **safe `<ReactMarkdown skipHtml>` draft notices with `Preview`/`Raw MD` toggle and `@media print` `DRAFT` watermark**, and optional **Redis Pub/Sub WS fanout**. |
| **Court-Ready & SOC Exports** | **PDF** (BSA 2023 Sec 63(4)(c) template, `WeasyPrint` warning + `ReportLab` fallback telemetry), **Canonical JSON**, **RFC 5987 safe download headers**, **Draft BNSS 2023 Sec 94 Notices**, and **strict OASIS STIX 2.1** (`x-adhiksha-entity` fallback, `simulated-demo` tagged when synthetic). |
| **Signed Immutable Ledger (`P2-5`)** | Append-only SHA-256 hash chain (`storage/ledger.db` or PostgreSQL) protected by abort triggers **plus Ed25519 signed checkpoint anchors** (`key_id` rotation, JSONL mirror, `/api/v1/ledger/anchors/*`) detecting full-file SQLite replacement attacks. |

---

## Screen Previews

| Officer Sign-In Portal (`/login`) | Live War Room & Anti-Canary HITL Gate #1 |
| :---: | :---: |
| ![Officer Sign-In Portal](docs/screenshots/02_login_portal.png) | ![Live War Room HITL Gate 1](docs/screenshots/05_war_room_hitl_gate1.png) |

| Interactive Syndicate Graph (`SYNDICATE-DEMO-01`) | Draft BNSS Sec 94 Notice (Safe Markdown + Print) |
| :---: | :---: |
| ![Syndicate Graph Force Layout](docs/screenshots/08_graph_force_full.png) | ![Legal Notice Safe Markdown Preview](docs/screenshots/17_legal_notice_preview.png) |

| Wired OSINT Pivot Log (Depth 0 & Depth 1) | `v1.0` Runtime Diagnostics & Adapter Matrix |
| :---: | :---: |
| ![OSINT Pivot Log](docs/screenshots/12_forensics_osint.png) | ![Settings v1.0 Diagnostics](docs/screenshots/03_settings_v1_diagnostics.png) |

*See all 20 freshly captured screenshots inside [`FULL_DOCUMENTATION.md`](FULL_DOCUMENTATION.md).*

---

## Prerequisites

- **Python** `3.11+` (tested on `3.12.16`) & [`uv`](https://docs.astral.sh/uv/) (recommended) or `pip`
- **Node.js** `20+` / `22+` & `npm`
- **Optional (for full live tooling):**
  - **Docker + Docker Compose v2** (isolated HTTP FastMCP containers, Playwright sandbox, `egress-proxy`, optional Neo4j 5.25)
  - **`tesseract-ocr`** (local offline screenshot OCR; baked into `backend/Dockerfile`, graceful fallback in `demo` mode on hosts without it)
  - **`jadx` CLI** (enhanced APK Java/Kotlin decompilation; automatic `androguard` Python fallback)
  - **WeasyPrint system libs (Pango/Cairo)** (high-craft HTML→PDF; pure-Python `ReportLab` fallback requires zero system libs and is surfaced in `/api/v1/health` and `/settings`)

---

## Installation

### Option A — Zero-Config Local Mode (`demo` / evaluation)

```bash
# 1. Clone the repository
git clone https://github.com/Adhi03f24/adhi03f24-adhiksha.git
cd adhi03f24-adhiksha

# 2. Install backend + frontend dependencies
make install

# 3. Copy environment template (defaults: demo, mock_deterministic LLM, SQLite+NetworkX, HITL enabled)
cp .env.example .env

# 4. Build the production Next.js 15 standalone frontend
make frontend-build

# 5. Launch Backend (:8000) + War Room UI (:3000) in one command
./scripts/run_adhiksha.sh
```

Open **`http://localhost:3000`**.

### Option B — Hardened Docker Compose Stack (Isolated HTTP FastMCP Workers)

```bash
# Validate Compose syntax (core + neo4j profiles)
make compose-check

# Boot Backend + Frontend + Demo Phish + 4 isolated FastMCP workers + Egress Proxy
docker compose --profile core up --build

# Optional: enable Neo4j 5.25 Knowledge Graph backend
docker compose --profile core --profile neo4j up --build
```

> **Note:** For production `EXECUTION_MODE=live` deployments, set `AUTH_MODE=required`, `JWT_SECRET_KEY` (≥32 chars), `MCP_TRANSPORT=http`, `LEDGER_SIGNING_KEY_PATH` (or `_B64`), and either `LOCAL_OFFICER_BOOTSTRAP_USER` + `LOCAL_OFFICER_BOOTSTRAP_PASSWORD` or `OIDC_*` variables. See [`IMPROVEMENT.md`](IMPROVEMENT.md) (`v1.1-1`) for the Docker Compose env passthrough checklist.

---

## How to Use ADHIKSHA

### A. Real Case Intake & Investigation Workflow (`/`)
1. **Sign In (`/login`):** When `AUTH_MODE=required` (or testing RBAC locally), authenticate with your officer username/password (or SSO/OIDC). All ledger sign-offs lock to your verified `badge_id:officer_id`.
2. **Upload Evidence:** Drop an `.apk`, `.pdf` (FIR/bank statement), or screenshot (`.png`/`.jpg`/`.webp`) into the **Evidence Vault Dropzone**. Review the instant **client-side SHA-256**, enter `Case Title`, `Investigating Unit`, `Priority`, and optional FIR notes, then click **`Vault & Launch Investigation`**.
3. **Or Submit URL / IOC / Text:** Use **`Phishing URL`**, **`Direct IOC`**, or **`Complaint Text`** tabs.
4. **Watch Live War Room (`/cases/[caseId]`):** Track the 7-stage `PipelineStepper` and expandable WebSocket event stream (authenticated via single-use 30s ticket). If a server restarted mid-run, click **`Resume from Checkpoint`**.
5. **Approve Per-Hop HITL Gates:** When paused (`AWAITING APPROVAL`), choose which IOCs to query AND pick the **Anti-Canary Pivot Scope**:
   - **`Selected hop only`** *(default — pauses again before depth + 1 IOCs)*
   - **`Authorize passive follow-up hops up to max depth`**
   Click **`Approve & Resume`**, **`Approve Selected`**, or **`Skip`**.
6. **Explore Syndicate Graph (`/cases/[caseId]/graph`):** Switch `Force` / `Concentric` / `Breadthfirst`, search nodes, toggle `Hide CDN Supernodes`, click **`OPSEC Path`**, inspect nodes in the **Evidence Drawer**, or export a `2×` **PNG**.
7. **Inspect Forensics (`/cases/[caseId]/forensics`):** Browse `APK Analysis` (incl. packer status), `Web Detonation`, `Screenshot OCR`, `OSINT Pivot Log`, and neutralized `Injection Firewall` events.
8. **Review Unmasking Plan & Export (`/cases/[caseId]/action-plan`):** Verify the Attribution Hypothesis & per-node-tagged Ranked Leads, toggle **`Preview`** / **`Raw MD`** on draft **BNSS Section 94** notices, use **`Print / Save Notice`** (retains `DRAFT` watermark), record officer sign-off, and download **PDF (BSA Sec 63)**, **Evidence JSON**, or **STIX 2.1 Bundle**.
9. **Audit Chain & Anchors (`/ledger`):** Click **`Verify Full Hash Chain`** to verify every SHA-256 link from genesis `seq #1`. Supervisors/admins can sign Ed25519 checkpoint anchors via `POST /api/v1/ledger/anchors/sign`.

### B. Training & Simulation Sandbox (Harmless 3-Case Syndicate Demo)
When `EXECUTION_MODE=demo`, the main `/` workspace stays clean for operational intake. To run the synthetic end-to-end demo:
1. Open **`/settings`** and expand **`Training & Simulation Sandbox`**.
2. Click **`Load Safe Demo Syndicate (All 3)`**:
   - **`DEMO-2026-001`**: Synthetic KSEB utility KYC scam APK (`kseb_bill_kyc_demo.apk`) with SMS-stealer permissions, masked Telegram bot, dev build path, and red-team prompt-injection payload.
   - **`DEMO-2026-002`**: Harmless local e-Challan phishing portal (`demo-phish:8090/echallan-pay`) sharing identical Favicon MMH3 & Firebase ID.
   - **`DEMO-2026-003`**: Task scam complaint + synthetic fake-UPI receipt PNG (`demo_003_upi_receipt.png`) demonstrating OCR extraction (`436300001234`, `demo.task.mule@okfake`, `+919000000101`).
3. Approve both HITL gates on each case and open `/cases/DEMO-2026-001/graph` to inspect **`SYNDICATE-DEMO-01`** with CDN/debug-cert supernodes excluded.

---

## Switching LLM Providers (Air-Gapped Local vs. Cloud)

| Mode | `LLM_PROVIDER` | Required Vars |
| :--- | :--- | :--- |
| Deterministic CI / Offline Testing | `mock_deterministic` *(default)* | None |
| Air-Gapped Police Lab (Local GPU/CPU) | `ollama` | `OLLAMA_BASE_URL`, `LLM_MODEL=llama3.1:8b` |
| Dedicated Local Inference Server | `vllm` | `VLLM_BASE_URL`, `LLM_MODEL`, optional `VLLM_API_KEY` |
| Cloud Demo / Rapid Triage | `gemini` / `openai` / `anthropic` | `GEMINI_API_KEY` / `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` |

Install optional LLM extras:
```bash
uv pip install --python .venv/bin/python -e ".[llm]"
```

---

## How Government Agencies Plug In Custom MCP Adapters

Cyber units (e.g., Kerala Police Cyberdome, state Cyber Cells, I4C / CFCFRMS teams) connect internal Bank KYC, Telecom CDR/IPDR, Passive DNS, or suspect-registry APIs **without modifying any agent, graph, or UI code**:

1. **Implement the matching Python `Protocol`** from [`mcp_servers/mcp_govt_adapters/interfaces.py`](mcp_servers/mcp_govt_adapters/interfaces.py) (starter template: [`custom_agency_template.py`](mcp_servers/mcp_govt_adapters/live_stubs/custom_agency_template.py)).
2. **Configure `mcp_servers/mcp_govt_adapters/adapters.yaml`** (from [`adapters.yaml.example`](mcp_servers/mcp_govt_adapters/adapters.yaml.example)), pointing to your module path and listing required environment variable **names** (never values).
3. **Restart `mcp-govt-adapters`.** `/api/v1/adapters` and the `/settings` **FastMCP Adapter Matrix** automatically flip the adapter status from `MOCK` to `LIVE`.

---

## Testing, CI & Verification

```bash
make test             # Full pytest suite (201 tests: unit, integration, security, e2e — 0 warnings)
make test-unit        # Unit tests (PDF/OCR, packer detector, anchors, breaker, WS fanout, v1.1 fixes)
make test-security    # Prompt-injection E2E + XSS escaping + Sprint 1 P0 hardening + RFC 5987 headers
make test-e2e         # Fresh DB -> 3 cases -> both HITL gates -> SYNDICATE-DEMO-01 -> PDF/JSON/STIX -> Ledger
make lint             # Ruff check across backend, mcp_servers, sandboxes, demo_fixtures, tests
make typecheck        # Strict mypy check (112 source files)
make frontend-build   # tsc --noEmit + eslint + next build (standalone, 11 routes)
make compose-check    # Validate Docker Compose syntax (core + neo4j + redis profiles)
```

All checks above run automatically on every push and PR via [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

---

## Troubleshooting

- **Backend returns `401 UNAUTHORIZED`:** When `AUTH_MODE=required` (default in `live`/`production`), sign in via `/login` (or send `Authorization: Bearer <jwt>`). For local dev demos, keep `EXECUTION_MODE=demo` and `AUTH_MODE=optional`.
- **`MCP_WORKER_UNAVAILABLE` / `CIRCUIT_OPEN`:** In `MCP_TRANSPORT=http` mode, confirm the corresponding FastMCP container (`8101`–`8104`) is healthy; after 5 consecutive failures the circuit breaker opens for 30s before probing again.
- **`WeasyPrint` fallback warning:** Without system Pango/Cairo libs, ADHIKSHA logs a `WARNING` once and falls back cleanly to pure-Python `ReportLabRenderer` (`pdf_renderer_active` is shown in `/api/v1/health` and `/settings`).
- **`tesseract` missing on host:** `EXECUTION_MODE=demo` uses a graceful fallback; for live OCR on host install `tesseract-ocr` (already baked into `backend/Dockerfile`).
- **Missing static styles after frontend rebuild:** Re-run `./scripts/run_adhiksha.sh` (refreshes `.next/static` and `public/` cleanly on every launch).
- **Regenerating screenshots:** Run `.venv/bin/python scripts/capture_docs_screenshots.py` (auto-starts isolated temporary servers on `:8000` / `:3000` and cleans up afterward).

---

## Release Status (`v1.0.0`)

All **5/5 `P0` blockers**, **9/9 `P1` gaps + APK packer detection**, **core `P2`/`P3` resilience/anchoring/UI/CI items**, and **9/9 post-audit `v1.1` polish fixes** are resolved and released as **`v1.0.0`**. See **[`IMPROVEMENT.md`](IMPROVEMENT.md)** for the full resolved audit log and deferred enterprise extras.

---

## Legal & Ethical Disclaimer

ADHIKSHA is an investigative triage and decision-support platform for authorized cybercrime units and defensive security research. **All draft legal notices are templates requiring formal review, verification, device-field completion, and signature by an authorized Investigating Officer before issuance.** ADHIKSHA never transmits external notices automatically, never executes untrusted APKs on the host OS, and bundles only harmless RFC 5737 / `.invalid` / local synthetic training fixtures.

---

## License

Open-source under GNU AGPL-3.0 (free for open-source projects, researchers, and public-sector Cyber Cells). Commercial closed-source licensing is available on request from Adhithiyan Maliackal (adhithiyanmaliackal@gmail.com).

Copyright (C) 2026 Adhithiyan Maliackal. See [`LICENSE`](LICENSE) for the full GNU Affero General Public License v3.0 text.
