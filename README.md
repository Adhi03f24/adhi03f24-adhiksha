# PROJECT ADHIKSHA `v1.1`

[![CI](https://github.com/Adhi03f24/adhi03f24-adhiksha/actions/workflows/ci.yml/badge.svg)](https://github.com/Adhi03f24/adhi03f24-adhiksha/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v1.1-22d3ee)](https://github.com/Adhi03f24/adhi03f24-adhiksha/releases)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL%20v3-blue.svg)](LICENSE)
[![Python 3.12](https://img.shields.io/badge/python-3.11%2B-3776ab)](pyproject.toml)
[![Next.js 15](https://img.shields.io/badge/next.js-15-0f172a)](frontend/package.json)

**Autonomous Digital Investigation, Hunter & Intelligence Knowledge-graph System for Holistic Attribution**

![ADHIKSHA War Room — Active Investigations & Syndicate Queue](docs/screenshots/07_overview_populated.png)

**ADHIKSHA `v1.1`** is a **Tier-1 Cybercrime First-Hour Triage & Cross-FIR Attribution Workbench** — local-first, zero-trust, officer-controlled, and aligned with Indian statutory workflows such as **Kerala Police Cyberdome**, **MHA I4C / CFCFRMS**, **BNSS 2023 Section 94**, and **BSA 2023 Section 63**, while remaining globally extensible through plug-and-play FastMCP adapters.

From a single seed artifact — a malicious **Android APK**, **phishing URL**, **PDF FIR / scanned image-only PDF / bank statement**, **WhatsApp / fake-UPI screenshot**, **UPI ID**, **12-digit UTR**, **phone number**, **crypto wallet**, or **complaint text** — ADHIKSHA validates file magic bytes & SHA-256 hashes via **bounded streaming uploads (`HTTP 413` / `HTTP 400`)**, reverse-engineers artifacts offline inside **isolated FastMCP worker processes** (with **`jadx 1.5.7`**, **Indian scam APK YARA rules**, and **RapidOCR fallback** for scanned PDFs/screenshots), enforces **mandatory `/login` SQLite `scrypt` RBAC + Admin Officer Management UI via an `HttpOnly` BFF proxy**, pauses at **per-hop anti-canary HITL approval gates**, renders a **strictly live Cytoscape.js Cross-FIR Syndicate Graph** (zero mock data in `live` mode), and generates draft **PDF (BSA Sec 63 via WeasyPrint `70.0` in Docker or ReportLab fallback)**, **Evidence JSON**, and **strict OASIS STIX 2.1** bundles anchored with **Ed25519 signed ledger checkpoints** and an optional **off-box WORM HTTP replication hook**.

> **Documentation Suite (`v1.1`):**
> - **[`docs/LIVE_CAPABILITIES_AND_BOUNDARIES.md`](docs/LIVE_CAPABILITIES_AND_BOUNDARIES.md)** — Brutally honest breakdown of what is **verified working live today** vs. what requires Linux kernel support, agency API keys, or enterprise infrastructure.
> - **[`FULL_DOCUMENTATION.md`](FULL_DOCUMENTATION.md)** — Complete operator & engineering manual with **20 fresh screenshots** of every page, tab, option, auth portal, API endpoint, MCP tools, ontology, and `.env` reference.
> - **[`IMPROVEMENT.md`](IMPROVEMENT.md)** — Complete audit log (`P0`–`P3` + `v1.1-1`–`v1.1-9`) and roadmap items.

---

## Features at a Glance (`v1.1`)

| Capability | What It Does |
| :--- | :--- |
| **One-Command Stack & Ollama Setup** | `npm run dev` (`scripts/dev.mjs`) boots Next.js 15 (`:3000`), FastAPI (`:8000`), and all 4 FastMCP Streamable-HTTP workers (`127.0.0.1:8101–8104`). `npm run setup:ollama` (`scripts/setup-ollama.mjs`) detects VRAM/RAM, picks `qwen2.5` (`32b`/`14b`/`7b`/`3b`), and configures `.env` (`--dry-run` supported). |
| **Multi-Modal Evidence Intake & Scanned PDF OCR** | Drag-and-drop `.apk`, `.pdf` (**`pypdf`** with `100`-page/`250k`-char caps + **automatic offline `rapidocr` fallback** on up to `15` image-only pages via `pypdfium2` or `pypdf` embedded images, tagged `pdf_rapidocr`), or screenshots (`.png`/`.jpg`/`.webp` with local **Tesseract OCR + pure-Python `rapidocr` fallback**). Uses **magic-byte verification** (`HTTP 400 INVALID_FILE_MAGIC`), **real-time upload progress / speed / ETA / Cancel**, bounded `1 MiB` streaming uploads (`HTTP 413`), and client-side WebCrypto SHA-256. |
| **Isolated FastMCP Transport (`P0-1`)** | `MCP_TRANSPORT=http` (enforced in `live` mode) dispatches all 4 FastMCP servers over streamable-HTTP RPC bound to `127.0.0.1` by default, with vault/rules path containment, fail-closed `MCP_WORKER_UNAVAILABLE`, **bounded exponential backoff + jitter**, and **per-server `ServerCircuitBreaker`** (`CIRCUIT_OPEN`). |
| **Mandatory Auth, RBAC & Officer Management UI** | Next.js edge middleware redirects unauthenticated pages directly to **`/login`**. Backed by BFF proxy (`/api/proxy/api/v1/*`), `HttpOnly; SameSite=Strict` cookies, CSRF origin/`Sec-Fetch-Site` checks, **single-use 30s opaque WS tickets**, SQLite salted `scrypt` `OfficerStore`, login rate limiting (`429`), 4-tier RBAC, and an **admin-only Officer Management panel** in `/settings` (create, enable/disable with `400 CANNOT_DISABLE_SELF` / `403 ACCOUNT_DISABLED`, password reset, JWT `token_version` & WS ticket revocation). |
| **Zero-Egress Static APK RE & Indian Scam YARA** | `androguard` **v3 → v2 → v1 DER signing cert extraction**, permissions & components, `.so` inspection (`pyelftools`), **containerized `jadx 1.5.7` decompilation** (`--profile core`), **YARA scanning (`25 MB`/entry, `100 MB` total)** including `indian_scam_kits.yar` (4 Indian OTP-stealer/utility-lure/accessibility/Firebase rules), and **refined packer detection** (zero false positives on React Native/Flutter/media/fonts). |
| **Offline Static C2/IOC Extractor (`static_c2_extractor.py`)** | Scans `classes*.dex`, `resources.arsc` (XML key provenance), `assets/` & `res/raw/`, bounded **Base64/Hex deobfuscation**, and bounded **custom `.so` libraries** (`libapp.so`). Extracts HTTP(S), **`ws://`/`wss://`**, Firebase hosts, masked Telegram bots, UPI IDs & phones — with a **benign-SDK boilerplate denylist** and **`ioc_provenance` badges** surfaced directly in the Forensics UI. |
| **Dynamic Web & Optional Dynamic APK Sandboxes** | `mcp_web_re` (5 tools) live-verified in Docker `--profile core` with **Playwright Chromium `161.0.8219.4`** + SSRF-enforcing `egress-proxy:3128` (`SANDBOX_UNAVAILABLE` on bare hosts). Optional `--profile dynamic` adds **`redroid` + `mitmproxy` (`block_global=true`)** on zero-internet `dynamic_net` mounting **`sandbox/frida_hooks/c2_ssl_dex_dump.js`** (requires Linux `binder_linux` / optional `/dev/kvm`). |
| **Prompt-Injection Firewall & Fail-Closed UI** | Neutralizes adversarial strings inside APKs, PDFs (including OCR whitespace-collapsed overrides), phishing DOMs, and OCR screenshots. Renders calm fail-closed states (`SANDBOX_UNAVAILABLE`, `ADAPTER_UNCONFIGURED`, `SSRF_BLOCKED`) instead of raw error boxes or fake data. |
| **Wired OSINT & Agency Adapters (`P1-2`)** | 9 free/optional-key OSINT tools (parallelized DNS `~77 ms`, `RDAP`, `crt.sh`, `ASN/Geo`, `urlscan`, `virustotal`, `abuseipdb`, GitHub/paste leaks, crypto, gated Telegram) + 7 agency adapter slots (`Shodan/Censys`, Bank KYC, CDR/IPDR, I4C). Unconfigured keys stay `UNCONFIGURED` in `live` mode. |
| **Per-Hop Anti-Canary HITL Gates (`P1-1`)** | LangGraph native `interrupt()` pauses before external OSINT (`depth_0_only` safe default vs explicit `up_to_max_depth`) and before drafting legal notices. Includes **restart recovery** (`Resume from Checkpoint`). |
| **Strictly Live Syndicate Graph** | Dual backend (**SQLite + NetworkX** default, optional **Neo4j 5.25**). Cytoscape.js renders **exclusively live backend entities** (zero hardcoded demo/mock nodes in `live` mode), CDN/debug-cert supernode toggle, community detection, **4-factor Weakest OPSEC Link scoring**, and clean empty state. |
| **Exports, Signed Immutable Ledger & WORM Hook** | Live **PDF** (BSA 2023 Sec 63 template via **WeasyPrint `70.0`** in Docker or ReportLab fallback), **Canonical JSON**, **draft BNSS 2023 Sec 94 Notices**, and **strict OASIS STIX 2.1**. Append-only SHA-256 hash chain with **abort triggers on both `audit_ledger` and `ledger_anchors`**, **Ed25519 signed checkpoint anchors**, and optional **`LEDGER_ANCHOR_WORM_URL`** HTTP replication (`replicated` / `failed` / `unconfigured`). |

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

# Boot Backend + Frontend + Demo Phish + 4 isolated FastMCP workers + Egress Proxy (live-verified: jadx 1.5.7, Playwright Chromium 161, WeasyPrint 70.0)
docker compose --profile core up -d

# Optional: enable Neo4j 5.25 Knowledge Graph backend
docker compose --profile core --profile neo4j up -d

# Optional: offline dynamic Android sandbox (redroid + mitmproxy sinkhole + Frida hooks).
# Requires a Linux host kernel with binder_linux (/dev/binderfs) and ideally /dev/kvm.
docker compose --profile dynamic up -d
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

Install optional LLM extras or run one-command local Ollama setup:
```bash
uv pip install --python .venv/bin/python -e ".[llm]"
npm run setup:ollama             # Detect GPU VRAM/RAM, pull qwen2.5 model, update .env
node scripts/setup-ollama.mjs --dry-run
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
make test             # Full hermetic pytest suite (220 tests: unit, integration, security, e2e — 0 failed)
make test-unit        # Unit tests (scanned PDF RapidOCR, YARA Indian scam kits, officer mgmt, WORM anchors)
make test-security    # Prompt-injection E2E + XSS escaping + Sprint 1 P0 hardening + RFC 5987 headers
make test-e2e         # Fresh DB -> 3 cases -> both HITL gates -> SYNDICATE-DEMO-01 -> PDF/JSON/STIX -> Ledger
make lint             # Ruff check across backend, mcp_servers, sandboxes, demo_fixtures, tests
make typecheck        # Strict mypy check (107 source files)
make frontend-build   # tsc --noEmit + eslint + next build (standalone, 11 routes)
docker compose --profile core --profile neo4j --profile redis --profile dynamic config --quiet
```

All checks above run automatically on every push and PR via [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

---

## Troubleshooting

- **Backend returns `401 UNAUTHORIZED`:** When `AUTH_MODE=required` (default in `live`/`production`), sign in via `/login` (or send `Authorization: Bearer <jwt>`). For local dev demos, keep `EXECUTION_MODE=demo` and `AUTH_MODE=optional`.
- **`MCP_WORKER_UNAVAILABLE` / `CIRCUIT_OPEN`:** In `MCP_TRANSPORT=http` mode, confirm the corresponding FastMCP container (`8101`–`8104`) is healthy; after 5 consecutive failures the circuit breaker opens for 30s before probing again.
- **`WeasyPrint` fallback warning:** Inside Docker (`backend/Dockerfile`), **`WeasyPrint 70.0`** is installed (with a harmless read-only `Fontconfig` cache warning). Bare Windows hosts without Pango/Cairo fall back cleanly to pure-Python `ReportLabRenderer` (`pdf_renderer_active` is shown in `/api/v1/health` and `/settings`).
- **`tesseract` missing on host:** `rapidocr-onnxruntime` runs automatically for screenshots and scanned image-only PDFs (up to `15` pages); for higher-fidelity URL capture on bare hosts install `tesseract-ocr` (already baked into `backend/Dockerfile`).
- **Missing static styles after frontend rebuild:** Re-run `./scripts/run_adhiksha.sh` (refreshes `.next/static` and `public/` cleanly on every launch).
- **Regenerating screenshots:** Run `.venv/bin/python scripts/capture_docs_screenshots.py` (auto-starts isolated temporary servers on `:8000` / `:3000` and cleans up afterward).

---

## Honest v1.1 Boundaries

See **[`docs/LIVE_CAPABILITIES_AND_BOUNDARIES.md`](docs/LIVE_CAPABILITIES_AND_BOUNDARIES.md)** for the full table. In short:
- **Dynamic Android unpacking requires Linux `binder_linux` / KVM:** `--profile dynamic` (`redroid` + `mitmproxy` sinkhole + `sandbox/frida_hooks/c2_ssl_dex_dump.js`) passes Compose config validation, but was not booted on this verification host (`/dev/binderfs` and `/dev/kvm` absent).
- **Live phishing URL detonation requires Docker:** Verified inside `--profile core` (Playwright Chromium `161.0.8219.4` + `egress-proxy:3128`); bare workstations (`npm run dev`) fail closed with `SANDBOX_UNAVAILABLE`.
- **Unconfigured paid/govt keys stay `UNCONFIGURED`:** `VT_API_KEY`, `SHODAN_API_KEY`, AbuseIPDB, URLScan, Censys, Bank KYC, CDR/IPDR, and I4C/CFCFRMS require authorized agency keys in `.env` / `adapters.yaml`.
- **Off-box WORM receiver is optional:** `LEDGER_ANCHOR_WORM_URL` is implemented and tested with mocked HTTP endpoints; it honestly reports `"unconfigured"` until pointed at a real agency WORM endpoint.
- **Single-node SQLite is for single-officer pilots:** Multi-officer Cyberdome production requires PostgreSQL + Neo4j + Redis + dedicated local Ollama/vLLM GPU server.
- **Legal outputs are officer-verified templates:** Draft BSA 2023 Sec 63 / BNSS 2023 Sec 94 documents are never auto-filed or auto-transmitted.

---

## Release Status (`v1.1`)

All **`v1.0` core milestones** plus **`v1.1` upgrades** (scanned image-only PDF RapidOCR fallback with `pdf_rapidocr` provenance, Indian scam APK YARA ruleset, Admin Officer Management backend + `/settings` UI, off-box WORM Ed25519 anchor replication hook, hermetic `220`-test suite, live-verified Docker `--profile core` with `jadx 1.5.7` / Playwright Chromium `161` / WeasyPrint `70.0`, `--profile dynamic` Redroid + mitmproxy + Frida hook script, and `npm run setup:ollama`) are verified in **`v1.1`**. See **[`IMPROVEMENT.md`](IMPROVEMENT.md)** and **[`docs/LIVE_CAPABILITIES_AND_BOUNDARIES.md`](docs/LIVE_CAPABILITIES_AND_BOUNDARIES.md)**.

---

## Legal & Ethical Disclaimer

ADHIKSHA is an investigative triage and decision-support platform for authorized cybercrime units and defensive security research. **All draft legal notices are templates requiring formal review, verification, device-field completion, and signature by an authorized Investigating Officer before issuance.** ADHIKSHA never transmits external notices automatically, never executes untrusted APKs on the host OS, and bundles only harmless RFC 5737 / `.invalid` / local synthetic training fixtures.

---

## License

Open-source under GNU AGPL-3.0 (free for open-source projects, researchers, and public-sector Cyber Cells). Commercial closed-source licensing is available on request from Adhithiyan Maliackal (adhithiyanmaliackal@gmail.com).

Copyright (C) 2026 Adhithiyan Maliackal. See [`LICENSE`](LICENSE) for the full GNU Affero General Public License v3.0 text.
