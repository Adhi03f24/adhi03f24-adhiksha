# ADHIKSHA v1.0 — Live Capabilities & Honest Boundaries

> **Positioning:** **Tier-1 Cybercrime First-Hour Triage & Cross-FIR Attribution Workbench** — local-first, zero-trust, officer-controlled, and open-source under **GNU AGPL-3.0** (commercial closed-source licensing available on request).

This document defines **exactly** what is verified working live in `ADHIKSHA v1.0` today versus what requires Docker isolation, agency API keys, or Phase-2 infrastructure. It is intended for Cyber Cell pilots, technical reviewers, and executive briefings — with zero marketing overclaims.

---

## Verified Working Live Today (`v1.0.0`)

### 1. One-Command Local Stack (`npm run dev`)
- Launches all **6 live services** from a single cross-platform launcher (`scripts/dev.mjs`) reading `.env`:
  - Next.js 15 War Room UI (`localhost:3000`)
  - FastAPI Backend (`127.0.0.1:8000`)
  - 4 separate FastMCP Streamable-HTTP workers (`127.0.0.1:8101–8104`: `mcp-apk-re`, `mcp-web-re`, `mcp-osint-free`, `mcp-govt-adapters`)
- Clean process-tree teardown on `Ctrl+C` (Windows & POSIX).
- All FastMCP workers default to `127.0.0.1` binding with vault/rules-dir path containment enforced in HTTP mode.

### 2. Mandatory Authentication, RBAC & Officer Accountability
- Next.js edge middleware (`frontend/src/middleware.ts`) redirects unauthenticated page requests directly to `/login` (`307`), while excluding `/api/` so large multipart uploads stream without middleware buffering.
- Passwords are stored in SQLite as **salted `scrypt` hashes** (`officers` table) — never plaintext in `.env` after initial first-run bootstrap.
- 4-tier RBAC (`viewer`, `investigator`, `supervisor_approver`, `admin`):
  - Only `admin` can list or provision officer accounts (`GET/POST /api/v1/auth/officers`).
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

### 4. Zero-Egress Static APK Reverse Engineering (`mcp_apk_re`)
- **Modern APK Signature Scheme extraction (`v3` → `v2` → `v1`):**
  - Uses `androguard` DER certificate extraction in strict priority order (`get_certificates_der_v3` → `get_certificates_der_v2` → `get_certificates_der_v1` / `get_certificates`), falling back to legacy `META-INF/*.RSA|*.DSA|*.EC` PKCS#7 / raw X.509 DER.
  - Records lowercase hex `SIGNING_CERT_SHA256`, `sig_scheme`, `serial_hex`, `issuer`, `subject`, validity dates, and `is_debug_cert`.
  - Flows into IOCs, `SigningCert` Cross-FIR graph nodes, and exports (with debug certificates treated as supernodes when excluded).
- **Manifest & native binary analysis:**
  - Binary AXML `AndroidManifest.xml` parsing via `androguard` (permissions risk matrix, exported components, SDK levels, application flags).
  - Native `.so` inspection via `pyelftools` and YARA scanning (`25 MB` per-entry / `100 MB` total budget so multi-DEX APKs scan cleanly).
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

### 6. Offline Screenshot OCR (`rapidocr`)
- Automatic fallback to pure-Python **`rapidocr-onnxruntime`** when host `tesseract` is absent (tested on Windows without external binaries).
- Extracts 12-digit UTRs, UPI VPAs (with `@` whitespace normalization), and Indian phone numbers, routed through the Prompt-Injection Firewall.

### 7. Live Telemetry, HITL Gates & Strictly Real Syndicate Graph
- **Non-blocking live LLM router:** Synchronous LLM/OCR calls run inside `asyncio.to_thread()` so FastAPI and WebSockets stay responsive during inference; supports `ollama`, `vllm`, `gemini`, `openai`, `anthropic`, and `mock_deterministic`.
- **Clean fail-closed UI states:** `SANDBOX_UNAVAILABLE` renders as *"Isolated Docker Sandbox Required (Fail-Closed)"*, `ADAPTER_UNCONFIGURED` / `API_KEY_UNCONFIGURED` as *"Adapter Ready — Awaiting Authorized Agency Key"*, and `SSRF_BLOCKED` as *"Blocked by SSRF Protection (Fail-Closed)"* — never screaming raw error codes or returning mock data in `live` mode.
- **Cytoscape.js Cross-FIR Syndicate Graph:** Renders **strictly live backend entities** (zero hardcoded demo/mock nodes in `live` mode), defaults to case-specific scope on `/cases/[caseId]/graph`, shows a clean empty state when no entities exist, and exposes supernode filtering (`Hide CDN Supernodes`).
- **Exports & Immutable Audit Ledger:** Live **PDF** (BSA Sec 63 template via WeasyPrint or ReportLab fallback), **Evidence JSON**, and **STIX 2.1** downloads; SHA-256 hash-chained SQLite ledger (`BEFORE UPDATE`/`DELETE` abort triggers on both `audit_ledger` and `ledger_anchors`) with **Ed25519 signed checkpoint anchors**.

---

## Honest v1.0 Boundaries (Explicitly Not Built / Phase-2)

| Area | Current Reality in v1.0 | Production / Phase-2 Path |
| :--- | :--- | :--- |
| **Packed / Runtime-Encrypted APKs** | Static triage only. Packed APKs (e.g., Jiagu, Bangcle, DexGuard) are detected and surfaced as high-impact `DataGapItem` notices. | Wire an isolated Android emulator + Frida dynamic-unpacking VM via `FRIDA_MCP_URL` (protocol stub provided, not bundled). |
| **Deep Decompilation & Native RE** | Uses `androguard_fallback` string/AXML analysis and `pyelftools` header/section inspection when `jadx` / Ghidra are absent. | Install `jadx` inside `mcp-apk-re` container and wire `GHIDRA_MCP_URL` for ARM/x86 decompilation. |
| **Live Phishing URL Detonation** | `mcp_web_re` **fails closed** (`SANDBOX_UNAVAILABLE`) on bare workstations (`npm run dev`). | Run `docker compose --profile core up --build` with ephemeral Playwright + SSRF-enforcing `egress-proxy` containers. |
| **Paid OSINT & Agency Feeds** | `VT_API_KEY`, `SHODAN_API_KEY`, `ABUSEIPDB_API_KEY`, `URLSCAN_API_KEY`, Censys, Bank/UPI mule trail, Telecom CDR/IPDR, and I4C/CFCFRMS stay **`UNCONFIGURED`** in `live` mode (zero fake data). | Deploying agency adds authorized API keys to `.env` or implements `Protocol` plugins in `mcp_servers/mcp_govt_adapters/adapters.yaml`. |
| **Multi-Officer Database Scale** | Single-node SQLite (`adhiksha.db`, `ledger.db`, `checkpoints.db`) suits a single-officer pilot/triage workstation. | Switch to **PostgreSQL** (`LEDGER_BACKEND=postgres`), **Neo4j 5.25** (`GRAPH_BACKEND=neo4j`), **Redis** WS fanout, and object storage. |
| **Off-Box Ledger Anchor Security** | Local `LEDGER_SIGNING_KEY_B64` protects against casual SQLite editing, not a host-root attacker who controls both DB and key. | Ship Ed25519 checkpoint anchors off-box to append-only WORM storage (S3 Object Lock / HSM / KMS). |
| **Scanned Image-Only PDFs & OCR Quirks** | Text PDFs extract via `pypdf`; image-only scanned PDFs warn rather than OCRing pages. `rapidocr` may occasionally drop punctuation (e.g., `:` in URLs) on low-contrast screenshots. | Add page-rasterization + OCR pipeline for scanned FIR PDFs and host `tesseract-ocr` for higher-fidelity URL capture. |
| **PDF Renderer Fidelity** | Without system Pango/Cairo libs on Windows, PDFs use pure-Python `ReportLabRenderer` fallback (`200 OK`, simpler styling). | Deploy via `backend/Dockerfile` with `WeasyPrint` system libraries installed. |
| **Account Lifecycle UI** | Officer provisioning (`POST /api/v1/auth/officers`) is admin API / Swagger only (no self-service password reset, MFA, or user-disable UI yet). | Add Admin Officer Management UI + enterprise SSO/OIDC (`OIDC_*` vars are already supported). |
| **Legal Admissibility** | Draft **BNSS 2023 Sec 94** notices and **BSA 2023 Sec 63** certificates are **officer-verified templates**, never auto-filed or auto-transmitted. | Mandatory review, field completion, and authorized signature by the Investigating Officer before issuance. |

---

## License

Open-source under **GNU AGPL-3.0** (free for open-source projects, researchers, and public-sector Cyber Cells). Commercial closed-source licensing is available on request from **Adhithiyan Maliackal** (`adhithiyanmaliackal@gmail.com`). See [`LICENSE`](../LICENSE).
