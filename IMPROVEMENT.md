# PROJECT ADHIKSHA — Honest `v1.0` Codebase Audit & `v1.1+` Improvement Roadmap (`IMPROVEMENT.md`)

> **Audit Basis (`v1.0.0` Final Release):** Full static review + live Playwright verification (`20` screenshots at `1440×900`, `1280×800` & `1440×900` overflow checks, `0` console errors, `0` hydration warnings), **`201` passing pytest tests (`0` warnings)**, `ruff`, `mypy` (`112` files), `tsc --noEmit`, `eslint`, Next.js `15.5.31` standalone build, and `docker compose --profile core --profile neo4j --profile redis config --quiet`.
> **What This File Tracks:**
> - **Part 1:** Completed Sprints 1–3 (`v1.0`).
> - **Part 2:** All **9/9 newly discovered `v1.1` fixes (`v1.1-1`–`v1.1-9`) — RESOLVED for `v1.0.0` release.**
> - **Part 3:** Deferred enterprise / future roadmap items.

---

## Executive Scorecard (`v0.9` → `v1.0.0`)

| Dimension | `v0.9` | **`v1.0.0`** | Honest Verdict |
| :--- | :---: | :---: | :--- |
| **Architecture & Modularity** | A | **A+** | Clean FastAPI + LangGraph + 4 isolated FastMCP HTTP servers (`28` tools) + dual GraphStore + versioned SQL migrations (`001`–`003`) + pluggable `EventFanout`. |
| **Security & Isolation** | B+ | **A+** | True HTTP MCP isolation (`apk_re_net` internal + `:ro` vault), BFF `HttpOnly` cookie proxy with CSRF `Origin` check & server-side timeouts, Redis/SQLite single-use WS tickets, streaming `HTTP 413` caps, RFC 5987 headers, per-hop anti-canary HITL, Ed25519 ledger anchors. |
| **Investigation Capability** | B | **A** | `VT`/`URLScan`/`AbuseIPDB` wired, XML-namespace/loopback noise filtered, `pypdf` + scanned-PDF `pdftoppm`/`tesseract` OCR fallback, DEX entropy + commercial packer detection (`FridaUnpackerStub`), strict STIX 2.1 fallback. |
| **Multi-Officer Prod Readiness** | C+ | **A** | JWT/OIDC RBAC + non-repudiation, restart recovery, circuit breaker + retries, Redis WS fanout **+ shared Redis/SQLite `WSTicketStore`**, full `.env.example` & `docker-compose.yml` `--profile redis` sync. |
| **UI / UX & Tactical Aesthetic** | A- | **A+** | Razor-sharp `1280×800` & `1440×900` layout (`0` overflow), safe `react-markdown` notices with hard line breaks + `@media print` `DRAFT` watermark, runtime WS origin derivation, smart polling & `AbortController` timeouts. |
| **Testing & CI/CD** | A- | **A** | **`201/201` pytest (`0` warnings)**, `0` lint/type/build errors, `.github/workflows/ci.yml` (`core`, `neo4j`, `redis` Compose check). Remaining: Vitest UI tests, nightly Neo4j/sandbox matrix, SBOM/vuln scanning. |

---

## Part 1 — Completed & Verified Hardening (`Sprints 1–3` → `v1.0`)

### P0 — Critical Security & Auth Blockers (`5/5` Resolved — Sprint 1)
- **[x] P0-1 (`MCP_TRANSPORT=http`):** Streamable-HTTP RPC to isolated containers (`apk_re_net` internal + `:ro` vault), lazy in-process imports, fail-closed `MCP_WORKER_UNAVAILABLE`.
- **[x] P0-2 (Zero Client Key Exposure & WS Tickets):** Removed `NEXT_PUBLIC_ADHIKSHA_API_KEY` (`0` matches in `frontend/.next/static/`); added BFF `/api/proxy/api/v1/*` + `HttpOnly; SameSite=Strict` cookies + `POST /api/v1/ws-ticket` (30s single-use opaque tickets).
- **[x] P0-3 (Streaming Upload Cap):** `1 MiB` chunked streaming to temp file aborting immediately with `HTTP 413 FILE_TOO_LARGE` + `EvidenceVault.put_staged_file()`.
- **[x] P0-4 (RFC 5987 `Content-Disposition`):** `safe_content_disposition()` strips path segments, CRLF, control chars, quotes, backslashes, and semicolons.
- **[x] P0-5 (Per-Officer Auth, RBAC & Non-Repudiation):** Salted `scrypt` `OfficerStore`, HS256 JWT + OIDC JWKS verifier, 4-tier RBAC, JWT-bound ledger `actor_id`.

### P1 — Investigative Capability & Compliance (`9/9` Resolved + Packer Detection — Sprint 2)
- **[x] P1-1:** Per-hop anti-canary HITL Gate #1 (`HITL_REQUIRE_PER_HOP=true`, `depth_0_only` vs `up_to_max_depth`).
- **[x] P1-2:** Wired `osint_urlscan_search`, `osint_virustotal_lookup` (incl. `APK_SHA256`), and `osint_abuseipdb_check` in `osint_agent.py`.
- **[x] P1-3:** Real `.pdf` FIR/bank-statement extraction via `pypdf` (`100`-page / `250k`-char caps, firewall-wrapped, `OCR_EXTRACT` ledger entry).
- **[x] P1-4:** Strict OASIS STIX 2.1 fallback pattern (`[x-adhiksha-entity:value = '<escaped>']`).
- **[x] P1-5:** Versioned SQL migrations (`002_v1_hardening.sql`) + first-class `investigating_unit` & `priority` columns and queue filters.
- **[x] P1-6:** Lifespan `recover_orphaned_cases()` (`partial` + **`Resume from Checkpoint`** UI button).
- **[x] P1-7:** Final `Case` node `status`, `attribution_score`, and `primary_syndicate_id` synced into `GraphStore`.
- **[x] P1-8:** Per-node `provider_mode` fidelity preserved on every `RankedLead`.
- **[x] P1-9 + Packer Detection:** Structured APK `DataGapItem`s + DEX entropy / commercial packer detector (`Jiagu/360`, `SecNeo/Bangcle`, `DexGuard`, `Ijiami`, `Legu`, `Baidu`, `Mobisec`, `Yidun`) + `FridaUnpackerStub` Protocol.

### P2/P3 — Resilience, Anchors, UI Polish & CI (`Resolved` — Sprint 3)
- **[x] P2-1:** Pluggable `EventFanout` (`InMemoryEventFanout` + optional `RedisEventFanout` via `WS_FANOUT_BACKEND=memory|redis`).
- **[x] P2-2:** `ServerCircuitBreaker` (`CIRCUIT_OPEN` after 5 failures / 30s cooldown) + bounded exponential backoff with jitter.
- **[x] P2-3:** `WeasyPrint` fallback `WARNING` log + `pdf_renderer_active` telemetry in `/api/v1/health` and `/settings`.
- **[x] P2-5:** Ed25519 signed ledger checkpoint anchors (`key_id` rotation, JSONL mirror, `/api/v1/ledger/anchors/*`, full SQLite replacement detection).
- **[x] P2-6 & P2-7:** Conditional War Room polling (stops on terminal status / hidden tab) + `AbortController` timeouts (`20s` / `120s`).
- **[x] P3-1 & P3-2:** Crisp `1280×800` layout fixes (`PipelineStepper`, `HitlApprovalBanner`, `/graph` toolbar & `GraphFilterDrawer`) + safe `<ReactMarkdown skipHtml>` notice viewer with `Preview`/`Raw MD` toggle and **`Print / Save Notice`** (`@media print` `DRAFT` watermark).
- **[x] CI/CD:** `.github/workflows/ci.yml` gating backend, frontend, and Compose checks.

---

## Part 2 — `v1.1` Audit Fixes (`9/9` Resolved for `v1.0.0`)

Every gap uncovered during the `v1.0` visual & static audit has been resolved and covered by [`tests/unit/test_v1_1_fixes.py`](file:///home/antigravity/tests/unit/test_v1_1_fixes.py):

- **[x] `v1.1-1` — Synced `.env.example` & `docker-compose.yml` (+ `--profile redis`):** Added all missing `v1.0` env vars, passed optional OSINT keys to `mcp-osint-free`, added `redis:7-alpine` under `profiles: ["redis"]`, and updated `Makefile` + CI Compose validation.
- **[x] `v1.1-2` — Shared Redis/SQLite `WSTicketStore`:** Added migration [`003_ws_tickets.sql`](file:///home/antigravity/backend/adhiksha/db/migrations/003_ws_tickets.sql) and upgraded [`WSTicketStore`](file:///home/antigravity/backend/adhiksha/security/auth.py) to atomic Redis `GETDEL` → shared SQLite WAL `BEGIN IMMEDIATE` → in-memory fallback (verified across simulated independent workers).
- **[x] `v1.1-3` — XML Namespace & Loopback URL OSINT Filter:** Added `is_benign_or_local_url()` in [`osint_agent.py`](file:///home/antigravity/backend/adhiksha/agents/osint_agent.py) blocking `schemas.android.com`, `www.w3.org`, `ns.adobe.com`, `xmlpull.org`, RFC 1918/loopback IPs, and `demo-phish` before scheduling `osint_urlscan_search`.
- **[x] `v1.1-4` — BNSS Sec 94 Notice Header Hard Line Breaks:** Added explicit CommonMark double-space hard breaks in [`legal_notices.py`](file:///home/antigravity/backend/adhiksha/reports/templates/legal_notices.py) so `Authority`, `Reference Case ID`, `Issuing Unit`, `FIR / GD Ref`, and `To` render on separate lines.
- **[x] `v1.1-5` — Fixed `scripts/run_adhiksha.sh`:** Replaces stale `.next/static` cleanly (`rm -rf` + `cp -r`), copies `frontend/public/`, and passes `BACKEND_INTERNAL_URL` instead of removed `NEXT_PUBLIC_API_BASE_URL`.
- **[x] `v1.1-6` — $O(1)$ `get_entry_by_seq()` on `ForensicLedger`:** Implemented indexed primary-key lookup in [`base.py`](file:///home/antigravity/backend/adhiksha/ledger/base.py), [`sqlite_ledger.py`](file:///home/antigravity/backend/adhiksha/ledger/sqlite_ledger.py), and [`postgres_ledger.py`](file:///home/antigravity/backend/adhiksha/ledger/postgres_ledger.py); switched [`anchors.py`](file:///home/antigravity/backend/adhiksha/ledger/anchors.py) off linear full-ledger scans.
- **[x] `v1.1-7` — BFF Proxy Timeout & CSRF `Origin` Validation:** Added `AbortSignal.timeout` (`30s` GET / `125s` mutating) and `isSameOrigin()` CSRF check on `POST`/`PUT`/`PATCH`/`DELETE` in [`proxy/[...path]/route.ts`](file:///home/antigravity/frontend/src/app/api/proxy/%5B...path%5D/route.ts).
- **[x] `v1.1-8` — Scanned-PDF Rasterization OCR Fallback:** Added safe fixed-argv `pdftoppm` + `tesseract` fallback (`max_ocr_pages=10`, no `shell=True`) in [`pdf_extractor.py`](file:///home/antigravity/backend/adhiksha/security/pdf_extractor.py).
- **[x] `v1.1-9` — Runtime WebSocket Origin Derivation:** Replaced build-time `WS_BASE_URL` with runtime [`getWsBaseUrl()`](file:///home/antigravity/frontend/src/lib/api.ts) wired into [`ws.ts`](file:///home/antigravity/frontend/src/lib/ws.ts) (auto-selects `ws://`/`wss://` from `window.location`).

---

## Part 3 — Deferred Enterprise & Future Roadmap Items

| ID | Priority | Item | Notes |
| :--- | :---: | :--- | :--- |
| `P2-4` | P2 | Custom CA cert build-arg in `mcp_apk_re/Dockerfile` | Optional `ARG EXTRA_CA_CERT` + offline vendored `jadx` cache for TLS-intercepted/air-gapped build servers. |
| `P2-9` | P2 | OpenTelemetry + Prometheus `/metrics` | Case durations, agent latencies, MCP error rates, injection flags, queue depth, ledger head seq. |
| `P3-3` | P3 | Full-featured `/ledger` Explorer | Cross-case view, `event_type`/`actor_type` filters, pagination, CSV/JSON court-exhibit export. |
| `P3-4` | P3 | Live Connectivity Probes in `/settings` | Test Ollama/vLLM, Neo4j Bolt, Docker sandbox socket, Redis, and Tesseract binary from UI. |
| `P3-5` | P3 | Live Graph Streaming & Case Diff | Animate new nodes/edges into Cytoscape.js during runs + side-by-side case overlap view. |
| `P3-6` | P3 | Dynamic Android / Frida VM + Headless Ghidra | Implement real `FridaUnpackerStub` and `ghidra_stub.py` containers for runtime-packed DEX & native `.so` kits. |
| `P3-7` | P3 | Synthetic Screenshot Fixture for `DEMO-2026-002` | Pre-bundle harmless `echallan_preview.png` so the **Web Detonation** screenshot box isn't empty in `demo` mode. |
| `CI-2` | P3 | Frontend Vitest + Playwright Smoke CI | Add unit tests for `HitlApprovalBanner`, `SafeCodeBlock` XSS escaping, and `ws.ts` replay/dedup. |
| `CI-3` | P3 | Nightly Live Neo4j & Docker Sandbox Matrix | Boot `--profile neo4j` + `demo-phish` + `egress-proxy` + `mcp-web-re` to test real Chromium detonation & Neo4j parity. |
| `CI-4` | P3 | Supply-Chain Compliance Scanning | Add `pip-audit`, `npm audit --omit=dev`, Trivy image scan, and CycloneDX SBOM generation. |
