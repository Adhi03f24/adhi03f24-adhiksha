# ADHIKSHA v1.1 — Live Capabilities & Honest Boundaries

> **Positioning:** **Tier-1 Cybercrime First-Hour Triage & Cross-FIR Attribution Workbench** — local-first, zero-trust, officer-controlled, and open-source under **GNU AGPL-3.0** (commercial closed-source licensing available on request).

This document defines **exactly** what is verified working live in `ADHIKSHA v1.1` today versus what requires host kernel support, agency API keys, or enterprise infrastructure. It is intended for Cyber Cell pilots, technical reviewers, and executive briefings — with zero marketing overclaims.

---

## Verified Working Live Today (`v1.1`)

### 1. One-Command Local Stack (`npm run dev`) & Ollama Setup (`npm run setup:ollama`)
- Launches all **6 live services** from a single cross-platform launcher (`scripts/dev.mjs`) reading `.env`:
  - Next.js 15 War Room UI (`localhost:3000`)
  - FastAPI Backend (`127.0.0.1:8000`)
  - 4 separate FastMCP Streamable-HTTP workers (`127.0.0.1:8101–8104`: `mcp-apk-re`, `mcp-web-re`, `mcp-osint-free`, `mcp-govt-adapters`)
- Clean process-tree teardown on `Ctrl+C` (Windows & POSIX).
- All FastMCP workers default to `127.0.0.1` binding with vault/rules-dir path containment enforced in HTTP mode.
- **`npm run setup:ollama` (`scripts/setup-ollama.mjs`):** Checks `ollama --version`, detects GPU VRAM via `nvidia-smi` (falling back to `os.totalmem()`), selects `qwen2.5:32b` (`>=44 GB`), `qwen2.5:14b` (`>=16 GB`), `qwen2.5:7b` (`>=8 GB`), or `qwen2.5:3b`, supports `--dry-run`, and updates `.env` (`LLM_PROVIDER=ollama`, `OLLAMA_MODEL`, `LLM_MODEL`) safely.

### 2. Mandatory Authentication, RBAC & Admin Officer Management UI
- Next.js edge middleware (`frontend/src/middleware.ts`) redirects unauthenticated page requests directly to `/login` (`307`), while excluding `/api/` so large multipart uploads stream without middleware buffering.
- Passwords are stored in SQLite as **salted `scrypt` hashes** (`officers` table) — never plaintext in `.env` after initial first-run bootstrap.
- 4-tier RBAC (`viewer`, `investigator`, `supervisor_approver`, `admin`):
  - Only `admin` can list, provision, enable/disable, or reset passwords for officer accounts (`GET/POST /api/v1/auth/officers`, `PATCH /api/v1/auth/officers/{username}`).
  - Admin-only **Officer Management** panel inside `/settings` (`OfficerManagementPanel.tsx`) provides a live officer table, **Create Officer** form, **Enable/Disable** toggle, and **Reset Password** action via `/api/proxy/api/v1/auth/officers`.
  - Self-disable is blocked (`HTTP 400 CANNOT_DISABLE_SELF`); disabled accounts are rejected at login (`HTTP 403 ACCOUNT_DISABLED`), active JWTs are invalidated via `token_version`, and WebSocket tickets are revoked.
  - Idempotent migration adds `officers.is_active` (default `1`) and `token_version` on legacy SQLite databases.
  - Only `supervisor_approver` or `admin` can approve **HITL Gate #2** (`legal_notice_approval_gate`).
- Login endpoint includes per-`(IP, username)` rate limiting (`429 RATE_LIMITED`) and dummy `scrypt` verification for unknown usernames to reduce timing side-channels.
- Sessions use `HttpOnly; SameSite=Strict` cookies via Next.js BFF proxy (`/api/proxy/*`) with CSRF origin checks, `Sec-Fetch-Site` validation, `X-Content-Type-Options: nosniff`, and single-use opaque 30s WebSocket tickets.

### 3. Bounded Large Evidence Intake & Magic-Byte Verification
- Client-side **WebCrypto SHA-256** is computed before upload.
- Real-time `XMLHttpRequest` upload progress UI displays **0–100% progress bar**, bytes transferred / total, live transfer speed (`MB/s` or `KB/s`), smoothed ETA, phase status (`Computing SHA-256…`, `Uploading…`, `Vaulting & hashing on server…`, `Complete`), and **Cancel Upload**.
- Bounded `1 MiB` chunked streaming uploads (`HTTP 413 FILE_TOO_LARGE`) with `APK_MAX_UPLOAD_MB` synced dynamically with `archive_guard.py`.
- **Magic-byte validation at intake** (`HTTP 400 INVALID_FILE_MAGIC`) checks true file signatures before persisting:
  - `.apk` → `PK\x03\x04`
  - `.pdf` → `%PDF-`
  - `.png` → `\x89PNG\r\n\x1a\n`
  - `.jpg` / `.jpeg` → `\xff\xd8\xff`
  - `.webp` → `RIFF...WEBP`

### 4. Zero-Egress Static APK Reverse Engineering (`mcp_apk_re`) & Indian Scam YARA Ruleset
- **Modern APK Signature Scheme extraction (`v3` → `v2` → `v1`):**
  - Uses `androguard` DER certificate extraction in strict priority order (`get_certificates_der_v3` → `get_certificates_der_v2` → `get_certificates_der_v1` / `get_certificates`), falling back to legacy `META-INF/*.RSA|*.DSA|*.EC` PKCS#7 / raw X.509 DER.
  - Records lowercase hex `SIGNING_CERT_SHA256`, `sig_scheme`, `serial_hex`, `issuer`, `subject`, validity dates, and `is_debug_cert`.
  - Flows into IOCs, `SigningCert` Cross-FIR graph nodes, and exports (with debug certificates treated as supernodes when excluded).
- **Manifest, native binary & YARA analysis:**
  - Binary AXML `AndroidManifest.xml` parsing via `androguard` (permissions risk matrix, exported components, SDK levels, application flags).
  - Native `.so` inspection via `pyelftools` and YARA scanning (`25 MB` per-entry / `100 MB` total budget so multi-DEX APKs scan cleanly).
  - **Expanded Indian scam APK YARA ruleset (`mcp_servers/mcp_apk_re/rules/indian_scam_kits.yar`):** Auto-loaded by `mcp_servers/common/yara_engine.py`, with 4 low-false-positive rules (`IN_SMS_Telegram_OTP_Stealer`, `IN_Fake_Utility_Govt_Lure`, `IN_Accessibility_Overlay_Abuse`, `IN_Firebase_DeviceAdmin_Persistence`), verified with positive scam payload hits and zero benign manifest/DEX hits.
- **Refined packer detection (low false positives):**
  - Detects known commercial packers (`Jiagu/360`, `SecNeo/Bangcle`, `DexGuard`, `Ijiami`, `Tencent Legu`, `Baidu Protect`, `AliProtect/Mobisec`, `NetEase Yidun`) and high-entropy encrypted DEX files (`>= 7.4`).
  - Avoids false-positive `Encrypted Asset Loader` alerts on legitimate React Native (`index.android.bundle`, `libhermes.so`, `libreactnative.so`), Flutter (`libflutter.so`, `libapp.so`, `flutter_assets/`), media, and font assets — flagging `Encrypted Asset Loader` only when paired with a tiny stub `classes.dex` (`< 120 KB`) or non-runtime high-entropy payload.

### 5. Enhanced Offline Static C2/IOC Extractor (`static_c2_extractor.py`)
- 100% offline extraction across:
  - `classes*.dex` string pools
  - `resources.arsc` (`strings.xml` & Firebase configs via `androguard`, preserving `resource_key`)
  - `assets/` & `res/raw/` text/config/JS bundles (`10 MB`/file, `40 MB` total, `200` files max)
  - Bounded **Base64 & Hex static deobfuscation** (`16–512` chars, `2,000` candidates max, `2.0s` wall-clock cap, `>= 85%` printable UTF-8 check)
  - Bounded **custom native `.so` string scanning** (`16 MB`/file, `48 MB` total, `40` files max; keeps `libapp.so` & custom JNI libs, skips noisy third-party engine runtimes)
- Extracts HTTP(S) URLs, **`ws://`/`wss://` WebSocket endpoints**, Firebase DB hosts, masked Telegram bot tokens (SHA-256 only), chat IDs, UPI IDs (strict handle filtering to prevent binary noise), and Indian phone numbers.
- **Benign-SDK boilerplate denylist** filters `schemas.android.com`, `w3.org`, `apache.org`, `ns.adobe.com`, `xml.org`, `xmlpull.org`, `example.com`/`.org`/`.net`, `ietf.org`, `mozilla.org`, `opensource.org`, `creativecommons.org`, `purl.org`, `localhost`, `127.0.0.1`, `0.0.0.0`, and `::1` in `live` mode.
- **`ioc_provenance` badges** (`source_artifact[:resource_key] · extraction_method`) and `websocket_urls` are propagated to `APKAnalysisResult` and rendered directly inside the Forensics UI (`ApkArtifactsView.tsx`).

### 6. Offline Screenshot & Scanned Image-Only PDF OCR (`rapidocr`)
- **Screenshot OCR:** Automatic fallback to pure-Python **`rapidocr-onnxruntime`** when host `tesseract` is absent. Extracts 12-digit UTRs, UPI VPAs (with `@` whitespace normalization), and Indian phone numbers, routed through the Prompt-Injection Firewall.
- **Scanned Image-Only PDF Offline OCR Fallback (`pdf_extractor.py`):** When `pypdf` extracts `< 30` non-whitespace characters per page, automatically runs offline `rapidocr` on up to `15` pages (`pypdfium2` page rasterization preferred → `pypdf` `page.images` + Pillow fallback). Extracted text passes through the Prompt-Injection Firewall (including whitespace-collapsed `instruction_override` handling) and IOC extractors with provenance tagged `source_artifact: "pdf_page_{n}"` and `extraction_method: "pdf_rapidocr"`.

### 7. Docker `--profile core` Hardened Stack (Live-Verified)
- `docker compose --profile core up -d` starts all **8 containers** (`7/7` healthchecked services `healthy`, `frontend` returning `HTTP 307` → `/login`, all 4 FastMCP HTTP circuit breakers `closed`):
  - **`adhiksha-mcp-apk-re`:** Containerized **`jadx 1.5.7`** verified (`jadx --version`) alongside `androguard`, `pyelftools`, and YARA (zero-egress internal `apk_re_net`, `read_only`, `seccomp`).
  - **`adhiksha-mcp-web-re` + `adhiksha-egress-proxy`:** Live Playwright + Chromium (`161.0.8219.4`) verified launching under `read_only` + `seccomp` + `cap_drop: ALL`, reaching SSRF-enforcing `egress-proxy:3128` on internal `sandbox_egress_net`.
  - **`adhiksha-backend`:** **`WeasyPrint 70.0`** (with Pango/Cairo/GDK-PixBuf libs) verified rendering PDFs (`pdf_renderer_active: "weasyprint"`).

### 8. Live Telemetry, HITL Gates, Strictly Real Syndicate Graph & WORM Anchor Hook
- **Non-blocking live LLM router:** Synchronous LLM/OCR calls run inside `asyncio.to_thread()` so FastAPI and WebSockets stay responsive during inference; supports `ollama`, `vllm`, `gemini`, `openai`, `anthropic`, and `mock_deterministic`.
- **Clean fail-closed UI states:** `SANDBOX_UNAVAILABLE` renders as *"Isolated Docker Sandbox Required (Fail-Closed)"*, `ADAPTER_UNCONFIGURED` / `API_KEY_UNCONFIGURED` as *"Adapter Ready — Awaiting Authorized Agency Key"*, and `SSRF_BLOCKED` as *"Blocked by SSRF Protection (Fail-Closed)"* — never screaming raw error codes or returning mock data in `live` mode.
- **Cytoscape.js Cross-FIR Syndicate Graph:** Renders **strictly live backend entities** (zero hardcoded demo/mock nodes in `live` mode), defaults to case-specific scope on `/cases/[caseId]/graph`, shows a clean empty state when no entities exist, and exposes supernode filtering (`Hide CDN Supernodes`).
- **Exports, Immutable Audit Ledger & Off-Box WORM Anchor Hook:** Live **PDF** (BSA Sec 63 template via WeasyPrint or ReportLab fallback), **Evidence JSON**, and **STIX 2.1** downloads; SHA-256 hash-chained SQLite ledger (`BEFORE UPDATE`/`DELETE` abort triggers on both `audit_ledger` and `ledger_anchors`) with **Ed25519 signed checkpoint anchors**. Supports optional `LEDGER_ANCHOR_WORM_URL` and `LEDGER_ANCHOR_WORM_BEARER_TOKEN` (`5s` timeout, non-fatal logging, replicates before the single immutable `INSERT`), reporting honest `worm_mirror` status: `"replicated"`, `"failed"`, or `"unconfigured"`.

### 9. Hermetic Test Suite (`220` Tests)
- `tests/conftest.py` isolates `STORAGE_ROOT` and strips leaked host provider keys (`GEMINI_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `VT_API_KEY`, etc.), while `tests/unit/test_image_ocr.py` mocks `rapidocr` for fallback tests — **220 passed, 0 failed**.

---

## Honest v1.1 Boundaries (Explicitly Not Built / Host-Dependent)

| Area | Current Reality in v1.1 | Production / Deployment Path |
| :--- | :--- | :--- |
| **Dynamic Android Unpacking (`--profile dynamic`)** | Real Compose profile (`redroid` + `mitmproxy` `block_global=true` sinkhole on zero-internet `dynamic_net`) and Frida hook script ([`sandbox/frida_hooks/c2_ssl_dex_dump.js`](../sandbox/frida_hooks/c2_ssl_dex_dump.js)) are included and validated (`docker compose --profile dynamic config`). **Not booted on this verification host** because `/dev/binderfs` and `/dev/kvm` are absent. | Run `--profile dynamic` on a dedicated Linux host kernel with `binder_linux` (`/dev/binderfs`) and ideally `/dev/kvm`, attaching `frida` inside the isolated lab only. |
| **Native Binary Decompilation** | `jadx 1.5.7` Java/Kotlin decompilation works inside `mcp-apk-re` Docker; native `.so` inspection uses `pyelftools` header/section/string scanning. | Wire an external headless Ghidra service via `GHIDRA_MCP_URL` for ARM/x86 decompilation. |
| **Live Phishing URL Detonation** | Verified inside Docker (`--profile core`: `mcp-web-re` Chromium + `egress-proxy:3128`). On bare workstations (`npm run dev`), `mcp_web_re` **fails closed** (`SANDBOX_UNAVAILABLE`). | Run `docker compose --profile core up -d` for isolated Playwright + SSRF-enforcing `egress-proxy` detonation. |
| **Paid OSINT & Agency Feeds** | `VT_API_KEY`, `SHODAN_API_KEY`, `ABUSEIPDB_API_KEY`, `URLSCAN_API_KEY`, Censys, Bank/UPI mule trail, Telecom CDR/IPDR, and I4C/CFCFRMS stay **`UNCONFIGURED`** in `live` mode (zero fake data). | Deploying agency adds authorized API keys to `.env` or implements `Protocol` plugins in `mcp_servers/mcp_govt_adapters/adapters.yaml`. |
| **Multi-Officer Database Scale** | Single-node SQLite (`adhiksha.db`, `ledger.db`, `checkpoints.db`) suits a single-officer pilot/triage workstation. | Switch to **PostgreSQL** (`LEDGER_BACKEND=postgres`), **Neo4j 5.25** (`GRAPH_BACKEND=neo4j`), **Redis** WS fanout, and object storage. |
| **Off-Box Ledger Anchor Receiver** | `LEDGER_ANCHOR_WORM_URL` HTTP hook is live and verified with mocked endpoints, returning `"unconfigured"` until pointed at a real append-only WORM receiver (S3 Object Lock proxy / KMS-backed audit collector). | Configure `LEDGER_ANCHOR_WORM_URL` + `LEDGER_ANCHOR_WORM_BEARER_TOKEN` in `.env` against an agency-owned WORM endpoint. |
| **OCR Fidelity Quirks** | Both screenshot and scanned image-only PDFs run offline via `rapidocr-onnxruntime` (up to `15` pages for PDFs). Low-contrast scans can occasionally drop punctuation (e.g., `:` in URLs) or spaces in all-caps headers. | Install host `tesseract-ocr` (baked into `backend/Dockerfile`) or configure a vision LLM for higher-fidelity noisy scans. |
| **PDF Renderer on Bare Windows vs Docker** | Inside `backend/Dockerfile`, **`WeasyPrint 70.0`** renders PDFs cleanly (with a benign `Fontconfig` read-only cache warning). Bare Windows hosts without Pango/Cairo still use pure-Python `ReportLabRenderer` fallback (`200 OK`, simpler styling). | Deploy via `backend/Dockerfile` (`docker compose --profile core`) for full WeasyPrint HTML→PDF fidelity. |
| **Account Lifecycle Extras** | Admin **Officer Management** UI handles create, enable/disable, and password reset (`PATCH`). Self-service password reset emails and built-in TOTP MFA are not bundled. | Use enterprise SSO/OIDC (`OIDC_*` vars are already supported) for MFA and centralized identity lifecycle. |
| **Legal Admissibility** | Draft **BNSS 2023 Sec 94** notices and **BSA 2023 Sec 63** certificates are **officer-verified templates**, never auto-filed or auto-transmitted. | Mandatory review, field completion, and authorized signature by the Investigating Officer before issuance. |

---

## License

Open-source under **GNU AGPL-3.0** (free for open-source projects, researchers, and public-sector Cyber Cells). Commercial closed-source licensing is available on request from **Adhithiyan Maliackal** (`adhithiyanmaliackal@gmail.com`). See [`LICENSE`](../LICENSE).
