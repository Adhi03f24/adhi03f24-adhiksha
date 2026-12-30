"""Record a single-take, unedited, 1x real-time 1920x1080 Full HD LIVE walkthrough of ADHIKSHA v1.0.

Boots:
  - 4 isolated FastMCP servers over real Streamable-HTTP (127.0.0.1:8101-8104)
  - FastAPI backend (EXECUTION_MODE=live, AUTH_MODE=required, MCP_TRANSPORT=http, LLM_PROVIDER=vllm)
  - Next.js frontend (1920x1080 viewport, smooth scrolling, subtle cursor + click ripple)

Outputs:
  - docs/demo/adhiksha_v1_live_walkthrough.mp4 (H.264, crf 16, slow, yuv420p, +faststart)
  - docs/demo/adhiksha_live_preview.gif (< 5 MB highlight loop)
"""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from dotenv import dotenv_values
from playwright.sync_api import Locator, Page, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
API_PORT = int(os.environ.get("WALKTHROUGH_API_PORT", "8010"))
WEB_PORT = int(os.environ.get("WALKTHROUGH_WEB_PORT", "3010"))
MCP_PORTS = {
    "mcp_apk_re": int(os.environ.get("MCP_APK_RE_PORT", "8101")),
    "mcp_web_re": int(os.environ.get("MCP_WEB_RE_PORT", "8102")),
    "mcp_osint_free": int(os.environ.get("MCP_OSINT_FREE_PORT", "8103")),
    "mcp_govt_adapters": int(os.environ.get("MCP_GOVT_ADAPTERS_PORT", "8104")),
}
API_URL = f"http://127.0.0.1:{API_PORT}"
WEB_URL = f"http://localhost:{WEB_PORT}"

DEMO_OUT = ROOT / "docs" / "demo"
APK_FIXTURE = ROOT / "demo_fixtures" / "generated" / "kseb_bill_kyc_demo.apk"
RECEIPT_FIXTURE = ROOT / "demo_fixtures" / "generated" / "demo_003_upi_receipt.png"
MP4_PATH = DEMO_OUT / "adhiksha_v1_live_walkthrough.mp4"
GIF_PATH = DEMO_OUT / "adhiksha_live_preview.gif"

CURSOR_INIT_SCRIPT = r"""
(() => {
  if (window.__adhikshaCursorInstalled) return;
  window.__adhikshaCursorInstalled = true;
  const install = () => {
    if (!document.body) {
      requestAnimationFrame(install);
      return;
    }
    const style = document.createElement('style');
    style.textContent = `
      #__adh_cursor {
        position: fixed;
        top: 0; left: 0;
        width: 20px; height: 20px;
        margin: -10px 0 0 -10px;
        border-radius: 9999px;
        border: 2px solid #22d3ee;
        background: rgba(34, 211, 238, 0.22);
        box-shadow: 0 0 14px rgba(34, 211, 238, 0.72);
        pointer-events: none;
        z-index: 2147483647;
        transform: translate3d(-100px, -100px, 0);
        transition: width 0.08s ease, height 0.08s ease;
      }
      .__adh_ripple {
        position: fixed;
        width: 14px; height: 14px;
        margin: -7px 0 0 -7px;
        border-radius: 9999px;
        border: 2px solid #f59e0b;
        background: rgba(245, 158, 11, 0.26);
        pointer-events: none;
        z-index: 2147483646;
        animation: __adh_rip 0.55s ease-out forwards;
      }
      @keyframes __adh_rip {
        0% { transform: scale(1); opacity: 0.95; }
        100% { transform: scale(4.2); opacity: 0; }
      }
    `;
    document.head.appendChild(style);
    const cursor = document.createElement('div');
    cursor.id = '__adh_cursor';
    document.body.appendChild(cursor);
    window.addEventListener('mousemove', (e) => {
      cursor.style.transform = `translate3d(${e.clientX}px, ${e.clientY}px, 0)`;
    }, { passive: true, capture: true });
    window.addEventListener('mousedown', (e) => {
      cursor.style.transform = `translate3d(${e.clientX}px, ${e.clientY}px, 0)`;
      const rip = document.createElement('div');
      rip.className = '__adh_ripple';
      rip.style.left = `${e.clientX}px`;
      rip.style.top = `${e.clientY}px`;
      document.body.appendChild(rip);
      setTimeout(() => rip.remove(), 600);
    }, { passive: true, capture: true });
  };
  install();
})();
"""


def wait_tcp(host: str, port: int, timeout: float = 35.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=1.0):
                return
        except OSError:
            time.sleep(0.25)
    raise RuntimeError(f"Timed out waiting for TCP {host}:{port}")


def wait_http(url: str, timeout: float = 40.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as r:
                if r.status < 500:
                    return
        except Exception:
            time.sleep(0.35)
    raise RuntimeError(f"Timed out waiting for {url}")


def api_json(method: str, path: str, body: dict | None = None, token: str | None = None) -> dict:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if data else {}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(f"{API_URL}{path}", data=data, method=method, headers=headers)
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode("utf-8"))


def drive_case_to_completion(case_id: str, token: str, timeout_s: float = 240.0) -> None:
    deadline = time.monotonic() + timeout_s
    last_status = "unknown"
    last_err = None
    last_gate = None
    last_resume_at = 0.0
    while time.monotonic() < deadline:
        try:
            c = api_json("GET", f"/api/v1/cases/{case_id}", token=token)
        except (TimeoutError, OSError) as exc:
            print(f"[Live] Poll retry for {case_id}: {exc}")
            time.sleep(1.0)
            continue
        last_status = str(c.get("status"))
        last_err = c.get("error_message")
        if last_status in {"completed", "partial"}:
            return
        if last_status == "failed":
            raise RuntimeError(f"{case_id} failed: {last_err}")
        if last_status == "awaiting_approval":
            gate = c.get("pending_hitl_gate") or {}
            gate_name = gate.get("gate_name")
            now = time.monotonic()
            if gate_name and (gate_name != last_gate or (now - last_resume_at) > 6.0):
                body: dict[str, object] = {
                    "gate_name": gate_name,
                    "decision": "approve",
                    "officer_id": "KL-CYBERDOME-01",
                }
                if gate_name == "osint_approval_gate":
                    body["osint_hop_approval_scope"] = "up_to_max_depth"
                try:
                    api_json("POST", f"/api/v1/cases/{case_id}/resume", body, token=token)
                    print(f"[Live] Approved {case_id} gate {gate_name}")
                    last_gate = gate_name
                    last_resume_at = now
                except Exception as exc:
                    print(f"[Live] Retry approving {case_id} gate {gate_name}: {exc}")
        else:
            last_gate = None
        time.sleep(0.5)
    raise TimeoutError(
        f"Timed out waiting for {case_id} completion (last_status={last_status}, gate={last_gate}, error={last_err})"
    )


def wait_gate(case_id: str, gate_name: str, token: str, timeout_s: float = 180.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            c = api_json("GET", f"/api/v1/cases/{case_id}", token=token)
        except (TimeoutError, OSError) as exc:
            print(f"[Live] Gate poll retry for {case_id}: {exc}")
            time.sleep(1.0)
            continue
        gate = c.get("pending_hitl_gate") or {}
        if c["status"] == "awaiting_approval" and gate.get("gate_name") == gate_name:
            return
        if c["status"] == "failed":
            print(f"[FAIL] Case {case_id} detail:", json.dumps(c, indent=2)[:1500])
            raise RuntimeError(f"{case_id} failed waiting for {gate_name}: {c.get('error_message')}")
        time.sleep(0.45)
    raise TimeoutError(f"Timed out waiting for {case_id} gate {gate_name}")


def move_to(page: Page, locator: Locator, steps: int = 16) -> tuple[float, float]:
    locator.scroll_into_view_if_needed()
    box = locator.bounding_box()
    if box is None:
        raise RuntimeError("Locator bounding box not found")
    tx = box["x"] + box["width"] / 2.0
    ty = box["y"] + box["height"] / 2.0
    page.mouse.move(tx, ty, steps=steps)
    page.wait_for_timeout(120)
    return tx, ty


def smooth_click(page: Page, locator: Locator, pause_ms: int = 450, steps: int = 16) -> None:
    tx, ty = move_to(page, locator, steps=steps)
    page.mouse.click(tx, ty)
    page.wait_for_timeout(pause_ms)


def smooth_type(page: Page, locator: Locator, text: str, delay_ms: int = 28, pause_ms: int = 250) -> None:
    tx, ty = move_to(page, locator, steps=14)
    page.mouse.click(tx, ty)
    page.wait_for_timeout(100)
    locator.fill("")
    page.keyboard.type(text, delay=delay_ms)
    page.wait_for_timeout(pause_ms)


def smooth_scroll(page: Page, delta_y: int, pause_ms: int = 900) -> None:
    page.evaluate(f"window.scrollBy({{ top: {delta_y}, left: 0, behavior: 'smooth' }});")
    page.wait_for_timeout(pause_ms)


def find_amber_node_point(page: Page, canvas_box: dict[str, float]) -> tuple[float, float]:
    try:
        from PIL import Image
    except ImportError:
        return canvas_box["x"] + canvas_box["width"] / 2, canvas_box["y"] + canvas_box["height"] / 2

    with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tf:
        tmp_png = Path(tf.name)
    try:
        page.screenshot(path=str(tmp_png))
        img = Image.open(tmp_png).convert("RGB")
        px = img.load()
        x0 = max(0, int(canvas_box["x"]) + 20)
        y0 = max(0, int(canvas_box["y"]) + 55)
        x1 = min(img.width - 1, int(canvas_box["x"] + canvas_box["width"]) - 20)
        y1 = min(img.height - 1, int(canvas_box["y"] + canvas_box["height"]) - 20)
        xs: list[int] = []
        ys: list[int] = []
        for y in range(y0, y1, 2):
            for x in range(x0, x1, 2):
                r, g, b = px[x, y]
                if r > 180 and 110 < g < 200 and b < 80:
                    xs.append(x)
                    ys.append(y)
        if xs and ys:
            return float(sum(xs) / len(xs)), float(sum(ys) / len(ys))
    finally:
        tmp_png.unlink(missing_ok=True)
    return canvas_box["x"] + canvas_box["width"] / 2, canvas_box["y"] + canvas_box["height"] / 2


def resolve_ffmpeg() -> str | None:
    found = shutil.which("ffmpeg")
    if found:
        return found
    try:
        import imageio_ffmpeg

        return imageio_ffmpeg.get_ffmpeg_exe()
    except Exception:
        return None


def probe_duration_seconds(path: Path) -> float:
    ffprobe = shutil.which("ffprobe")
    if ffprobe:
        out = subprocess.check_output(
            [ffprobe, "-v", "error", "-show_entries", "format=duration", "-of", "default=noprint_wrappers=1:nokey=1", str(path)],
            text=True,
        ).strip()
        return float(out)
    ffmpeg = resolve_ffmpeg()
    if ffmpeg:
        res = subprocess.run([ffmpeg, "-i", str(path)], capture_output=True, text=True, check=False)
        m = re.search(r"Duration:\s*(\d+):(\d+):(\d+(?:\.\d+)?)", res.stderr)
        if m:
            return int(m.group(1)) * 3600 + int(m.group(2)) * 60 + float(m.group(3))
    return 0.0


def main() -> int:
    DEMO_OUT.mkdir(parents=True, exist_ok=True)
    storage_dir = Path(tempfile.mkdtemp(prefix="adhiksha_live_walkthrough_"))
    vault_dir = storage_dir / "vault"
    vault_dir.mkdir(parents=True, exist_ok=True)
    video_tmp_dir = Path(tempfile.mkdtemp(prefix="adhiksha_live_pw_"))
    download_tmp_dir = Path(tempfile.mkdtemp(prefix="adhiksha_live_dl_"))

    dotenv = dotenv_values(ROOT / ".env")
    vllm_base_url = str(dotenv.get("VLLM_BASE_URL") or os.environ.get("VLLM_BASE_URL") or "")
    vllm_api_key = str(dotenv.get("VLLM_API_KEY") or os.environ.get("VLLM_API_KEY") or "")
    llm_model = str(dotenv.get("LLM_MODEL") or os.environ.get("LLM_MODEL") or "auto/coding:free")
    if not vllm_base_url or not vllm_api_key:
        raise RuntimeError("VLLM_BASE_URL and VLLM_API_KEY must be set in .env for LIVE walkthrough.")

    boot_user = "si_cyberdome_pilot"
    boot_pass = f"Pilot-{secrets.token_urlsafe(12)}"
    jwt_secret = secrets.token_urlsafe(48)
    ed_key = Ed25519PrivateKey.generate()
    ed_b64 = base64.b64encode(
        ed_key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    ).decode("ascii")

    common_env = os.environ.copy()
    common_env.update(
        {
            "EXECUTION_MODE": "live",
            "STORAGE_ROOT": str(storage_dir),
            "MCP_SHARED_VAULT_MOUNT": str(vault_dir).replace("\\", "/"),
            "PYTHONUNBUFFERED": "1",
        }
    )

    mcp_procs: list[subprocess.Popen[bytes]] = []
    mcp_modules = [
        ("mcp_apk_re", "mcp_servers.mcp_apk_re.server"),
        ("mcp_web_re", "mcp_servers.mcp_web_re.server"),
        ("mcp_osint_free", "mcp_servers.mcp_osint_free.server"),
        ("mcp_govt_adapters", "mcp_servers.mcp_govt_adapters.server"),
    ]

    env_be = common_env.copy()
    env_be.update(
        {
            "AUTH_MODE": "required",
            "JWT_SECRET_KEY": jwt_secret,
            "LOCAL_OFFICER_BOOTSTRAP_USER": boot_user,
            "LOCAL_OFFICER_BOOTSTRAP_PASSWORD": boot_pass,
            "LOCAL_OFFICER_BOOTSTRAP_BADGE": "KL-CYBERDOME-01",
            "LOCAL_OFFICER_BOOTSTRAP_NAME": "SI Arjun Nair",
            "LEDGER_SIGNING_KEY_B64": ed_b64,
            "MCP_TRANSPORT": "http",
            "MCP_APK_RE_URL": f"http://127.0.0.1:{MCP_PORTS['mcp_apk_re']}/mcp",
            "MCP_WEB_RE_URL": f"http://127.0.0.1:{MCP_PORTS['mcp_web_re']}/mcp",
            "MCP_OSINT_FREE_URL": f"http://127.0.0.1:{MCP_PORTS['mcp_osint_free']}/mcp",
            "MCP_GOVT_ADAPTERS_URL": f"http://127.0.0.1:{MCP_PORTS['mcp_govt_adapters']}/mcp",
            "LLM_PROVIDER": "vllm",
            "LLM_MODEL": llm_model,
            "VLLM_BASE_URL": vllm_base_url,
            "VLLM_API_KEY": vllm_api_key,
            "LLM_TIMEOUT_SECONDS": "90",
            "HITL_ENABLED": "true",
            "HITL_AUTO_APPROVE_DEMO": "false",
            "HITL_REQUIRE_PER_HOP": "true",
            "OCR_BACKEND": "auto",
            "CORS_ALLOWED_ORIGINS": f"http://localhost:{WEB_PORT},http://127.0.0.1:{WEB_PORT}",
            "WS_FANOUT_BACKEND": "memory",
        }
    )

    env_fe = os.environ.copy()
    env_fe.update(
        {
            "PORT": str(WEB_PORT),
            "HOSTNAME": "127.0.0.1",
            "BACKEND_INTERNAL_URL": API_URL,
            "NEXT_PUBLIC_WS_BASE_URL": f"ws://localhost:{API_PORT}",
        }
    )

    be: subprocess.Popen[bytes] | None = None
    fe: subprocess.Popen[bytes] | None = None
    be_log_path = storage_dir / "backend.log"
    be_log_file = open(be_log_path, "wb")
    console_errors: list[str] = []
    raw_webm: Path | None = None
    t_start = time.monotonic()

    try:
        # 1. Start all 4 FastMCP HTTP servers
        for name, mod in mcp_modules:
            port = MCP_PORTS[name]
            print(f"[Boot] Starting {name} on 127.0.0.1:{port} (streamable-http)")
            proc = subprocess.Popen(
                [sys.executable, "-m", mod, "--transport", "streamable-http", "--host", "127.0.0.1", "--port", str(port)],
                cwd=str(ROOT),
                env=common_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            mcp_procs.append(proc)
        for name, _ in mcp_modules:
            wait_tcp("127.0.0.1", MCP_PORTS[name], 35)
        print("[Boot] All 4 FastMCP HTTP servers listening.")

        # 2. Start Backend + Frontend
        be = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "adhiksha.main:app", "--host", "127.0.0.1", "--port", str(API_PORT)],
            cwd=str(ROOT),
            env=env_be,
            stdout=be_log_file,
            stderr=subprocess.STDOUT,
        )
        next_bin = ROOT / "frontend" / "node_modules" / "next" / "dist" / "bin" / "next"
        fe = subprocess.Popen(
            ["node", str(next_bin), "dev", "-H", "127.0.0.1", "-p", str(WEB_PORT)],
            cwd=str(ROOT / "frontend"),
            env=env_fe,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )

        wait_http(f"{API_URL}/api/v1/health", 45)
        wait_http(f"{WEB_URL}/login", 45)

        health = api_json("GET", "/api/v1/health")
        print("[Health]", json.dumps(health))
        assert health["execution_mode"] == "live", f"Expected live, got {health}"
        assert health["mcp_transport"] == "http", f"Expected http, got {health}"
        assert health["llm_provider"] == "vllm", f"Expected vllm, got {health}"
        assert health["ledger_valid"] is True, f"Ledger invalid: {health}"
        assert all(v == "closed" for v in health["mcp_circuit_states"].values()), f"Circuit open: {health}"

        login_res = api_json("POST", "/api/v1/auth/login", {"username": boot_user, "password": boot_pass})
        api_token = str(login_res["access_token"])
        api_json("POST", "/api/v1/ledger/anchors/sign", token=api_token)

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(
                viewport={"width": 1920, "height": 1080},
                color_scheme="dark",
                accept_downloads=True,
                record_video_dir=str(video_tmp_dir),
                record_video_size={"width": 1920, "height": 1080},
            )
            context.add_init_script(CURSOR_INIT_SCRIPT)
            page = context.new_page()

            def on_console(m) -> None:
                if m.type == "error":
                    if "401" in m.text and "/login" in page.url:
                        return
                    console_errors.append(f"{page.url}: {m.text}")

            page.on("console", on_console)

            # ------------------------------------------------------------------
            # SCENE 1: /login Sign-In (verify NO red "API Offline" flash!)
            # ------------------------------------------------------------------
            print("[Scene 1] /login sign-in (KL-CYBERDOME-01)")
            page.goto(f"{WEB_URL}/login", wait_until="domcontentloaded", timeout=45000)
            page.get_by_role("button", name="Sign In to War Room").wait_for(state="visible", timeout=30000)
            page.wait_for_timeout(800)
            header_text_initial = page.locator("header").inner_text()
            if "API OFFLINE" in header_text_initial.upper():
                raise AssertionError(f"Header showed API Offline on /login: {header_text_initial!r}")
            page.wait_for_timeout(700)
            smooth_type(page, page.get_by_label("Officer Username"), boot_user, delay_ms=34, pause_ms=250)
            smooth_type(page, page.get_by_label("Password"), boot_pass, delay_ms=22, pause_ms=350)
            smooth_click(page, page.get_by_role("button", name="Sign In to War Room"), pause_ms=1000)
            page.wait_for_url(f"{WEB_URL}/", timeout=20000)
            page.wait_for_load_state("networkidle")
            page.wait_for_timeout(1500)
            badge = page.locator("header").get_by_text("KL-CYBERDOME-01").first
            if badge.count() > 0:
                move_to(page, badge, steps=16)
                page.wait_for_timeout(1200)

            # ------------------------------------------------------------------
            # SCENE 2: Live Upload of kseb_bill_kyc_demo.apk -> War Room + HITL
            # ------------------------------------------------------------------
            print("[Scene 2] Live upload of kseb_bill_kyc_demo.apk")
            file_input = page.locator('input[type="file"]').first
            dropzone = page.get_by_text("Evidence Vault Dropzone").first
            move_to(page, dropzone, steps=16)
            file_input.set_input_files(str(APK_FIXTURE))
            page.wait_for_timeout(1800)  # Show WebCrypto SHA-256 live
            smooth_type(page, page.get_by_label("Case Title", exact=True), "KSEB Utility KYC Stealer (Live)", delay_ms=24, pause_ms=250)
            smooth_type(page, page.get_by_label("Investigating Unit", exact=True), "Kerala Police Cyberdome", delay_ms=22, pause_ms=250)
            priority_sel = page.locator("label").filter(has_text="Priority").locator("select").first
            smooth_click(page, priority_sel, pause_ms=200)
            priority_sel.select_option("critical")
            page.wait_for_timeout(350)
            smooth_type(
                page,
                page.get_by_label("FIR / Complaint Summary (Optional)", exact=True),
                "FIR 2026/KD-201: Victim received fake electricity KYC APK on WhatsApp.",
                delay_ms=16,
                pause_ms=450,
            )
            smooth_click(page, page.get_by_role("button", name="Vault & Launch Investigation"), pause_ms=1000)
            page.wait_for_url("**/cases/**", timeout=25000)
            apk_case_id = page.url.rstrip("/").split("/")[-1]
            print(f"[Scene 2] Launched APK case: {apk_case_id}")
            page.wait_for_load_state("networkidle")

            wait_gate(apk_case_id, "osint_approval_gate", api_token, timeout_s=120.0)
            page.wait_for_timeout(2000)

            first_env = page.locator("section details summary").first
            if first_env.count() > 0:
                smooth_click(page, first_env, pause_ms=1600)

            scope_radio = page.get_by_text("Authorize passive follow-up hops up to max depth").first
            if scope_radio.count() > 0:
                smooth_click(page, scope_radio, pause_ms=1000)
            note_box = page.get_by_placeholder("e.g., Authorized passive OSINT scope for FIR #2026-01")
            if note_box.count() > 0:
                smooth_type(page, note_box, "Live passive OSINT approved", delay_ms=20, pause_ms=350)
            smooth_click(page, page.get_by_role("button", name="Approve & Resume"), pause_ms=900)

            wait_gate(apk_case_id, "legal_notice_approval_gate", api_token, timeout_s=180.0)
            page.wait_for_timeout(1800)
            smooth_click(page, page.get_by_role("button", name="Approve & Resume"), pause_ms=1000)
            drive_case_to_completion(apk_case_id, api_token, timeout_s=180.0)
            page.wait_for_timeout(1500)

            # ------------------------------------------------------------------
            # SCENE 3: Live Upload of demo_003_upi_receipt.png (RapidOCR LIVE!)
            # ------------------------------------------------------------------
            print("[Scene 3] Live upload of demo_003_upi_receipt.png")
            home_link = page.locator('a[href="/"]').first
            if home_link.count() > 0:
                smooth_click(page, home_link, pause_ms=900)
            else:
                page.goto(f"{WEB_URL}/", wait_until="domcontentloaded")
            page.wait_for_url(f"{WEB_URL}/", timeout=20000)
            page.locator('input[type="file"]').first.wait_for(state="attached", timeout=20000)
            page.locator('input[type="file"]').first.set_input_files(str(RECEIPT_FIXTURE))
            page.wait_for_timeout(1600)
            smooth_type(page, page.get_by_label("Case Title", exact=True), "UPI Task Scam Receipt (Live OCR)", delay_ms=24, pause_ms=250)
            smooth_click(page, page.get_by_role("button", name="Vault & Launch Investigation"), pause_ms=1000)
            page.wait_for_url("**/cases/**", timeout=25000)
            ocr_case_id = page.url.rstrip("/").split("/")[-1]
            print(f"[Scene 3] Launched OCR case: {ocr_case_id}")
            page.wait_for_load_state("networkidle")
            page.wait_for_timeout(1500)
            drive_case_to_completion(ocr_case_id, api_token, timeout_s=180.0)
            api_json("POST", "/api/v1/ledger/anchors/sign", token=api_token)
            page.wait_for_timeout(1000)

            # ------------------------------------------------------------------
            # SCENE 4: /forensics (APK Analysis, OSINT, Injection, Screenshot OCR)
            # ------------------------------------------------------------------
            print("[Scene 4] Forensics tabs (APK + OSINT + Firewall + Live RapidOCR)")
            page.goto(f"{WEB_URL}/cases/{apk_case_id}/forensics", wait_until="domcontentloaded")
            page.wait_for_timeout(1800)
            smooth_scroll(page, 480, pause_ms=1000)
            smooth_scroll(page, -480, pause_ms=600)

            smooth_click(page, page.get_by_role("tab", name="OSINT Pivot Log"), pause_ms=1600)
            smooth_scroll(page, 380, pause_ms=900)
            smooth_scroll(page, -380, pause_ms=500)

            smooth_click(page, page.get_by_role("tab", name="Injection Firewall"), pause_ms=1800)

            page.goto(f"{WEB_URL}/cases/{ocr_case_id}/forensics", wait_until="domcontentloaded")
            page.wait_for_timeout(1200)
            smooth_click(page, page.get_by_role("tab", name="Screenshot OCR"), pause_ms=2200)
            ocr_body = page.locator("main").inner_text()
            print("[Scene 4] OCR snippet check -> 436300001234:", "436300001234" in ocr_body, "| rapidocr:", "rapidocr" in ocr_body.lower())
            smooth_scroll(page, 320, pause_ms=1200)

            # ------------------------------------------------------------------
            # SCENE 5: /graph (Layouts, Search, OPSEC Path, Drawer, PNG Export)
            # ------------------------------------------------------------------
            print("[Scene 5] Interactive Knowledge Graph")
            page.goto(f"{WEB_URL}/cases/{apk_case_id}/graph", wait_until="domcontentloaded")
            page.wait_for_timeout(2400)
            smooth_click(page, page.get_by_role("button", name="Concentric"), pause_ms=1500)
            smooth_click(page, page.get_by_role("button", name="Breadthfirst"), pause_ms=1500)
            smooth_click(page, page.get_by_role("button", name="Force"), pause_ms=1500)

            search_input = page.get_by_placeholder("Find node / UPI / IP…")
            if search_input.count() > 0:
                smooth_type(page, search_input, "kseb", delay_ms=45, pause_ms=1200)
                search_input.fill("")
                page.wait_for_timeout(600)

            opsec_btn = page.get_by_role("button", name="OPSEC Path")
            if opsec_btn.count() > 0:
                smooth_click(page, opsec_btn, pause_ms=1500)

            canvas_el = page.locator('[aria-label="Interactive Syndicate Knowledge Graph"]').first
            cbox = canvas_el.bounding_box()
            if cbox is not None:
                ax, ay = find_amber_node_point(page, cbox)
                page.mouse.move(ax, ay, steps=18)
                page.wait_for_timeout(200)
                page.mouse.click(ax, ay)
                page.wait_for_timeout(1800)

            png_btn = page.get_by_role("button", name="PNG")
            if png_btn.count() > 0:
                with page.expect_download(timeout=15000) as dl_png:
                    smooth_click(page, png_btn, pause_ms=700)
                dl_png.value.save_as(str(download_tmp_dir / dl_png.value.suggested_filename))

            # ------------------------------------------------------------------
            # SCENE 6: /action-plan (Attribution, BNSS Sec 94, Sign-Off, Exports)
            # ------------------------------------------------------------------
            print("[Scene 6] Action Plan, BNSS Sec 94, Sign-Off & Exports")
            page.goto(f"{WEB_URL}/cases/{apk_case_id}/action-plan", wait_until="domcontentloaded")
            page.wait_for_timeout(2000)
            smooth_scroll(page, 480, pause_ms=1200)

            notice_banner = page.get_by_text("DRAFT — REQUIRES INVESTIGATING OFFICER APPROVAL").first
            if notice_banner.count() > 0:
                notice_banner.scroll_into_view_if_needed()
                page.wait_for_timeout(1500)
                smooth_click(page, page.get_by_role("button", name="Raw MD"), pause_ms=1400)
                smooth_click(page, page.get_by_role("button", name="Preview"), pause_ms=1400)
                sign_btn = page.get_by_role("button", name="Record Sign-Off")
                if sign_btn.count() > 0:
                    smooth_click(page, sign_btn, pause_ms=1600)

            smooth_scroll(page, -1200, pause_ms=800)
            for label in ("PDF (BSA Sec 63)", "Evidence JSON", "STIX 2.1 Bundle"):
                btn = page.get_by_role("button", name=label)
                if btn.count() > 0:
                    with page.expect_download(timeout=30000) as dl_info:
                        smooth_click(page, btn, pause_ms=700)
                    dl_info.value.save_as(str(download_tmp_dir / dl_info.value.suggested_filename))
                    page.wait_for_timeout(800)

            # ------------------------------------------------------------------
            # SCENE 7: /ledger, Ctrl+K Palette & /settings (LIVE verification!)
            # ------------------------------------------------------------------
            print("[Scene 7] Audit Ledger, Ctrl+K Palette & Live /settings")
            smooth_click(page, page.get_by_role("link", name="Audit Ledger"), pause_ms=1400)
            page.wait_for_timeout(1200)
            smooth_click(page, page.get_by_role("button", name="Verify Full Hash Chain"), pause_ms=2000)
            smooth_scroll(page, 300, pause_ms=1000)

            page.keyboard.press("Control+k")
            page.wait_for_timeout(1600)
            page.keyboard.press("Escape")
            page.wait_for_timeout(500)

            smooth_click(page, page.get_by_role("link", name="Adapters & System"), pause_ms=1600)
            page.wait_for_timeout(2200)
            smooth_scroll(page, 260, pause_ms=1800)

            video = page.video
            context.close()
            browser.close()
            if video is not None:
                raw_webm = Path(video.path())

        elapsed = time.monotonic() - t_start
        print(f"Raw live capture elapsed: {elapsed:.1f}s | Console errors: {len(console_errors)}")
        for err in console_errors:
            print("CONSOLE_ERROR:", err)

        if raw_webm is None or not raw_webm.is_file():
            raise RuntimeError("Playwright did not produce a recorded video file.")

        ffmpeg = resolve_ffmpeg()
        if ffmpeg:
            print("Transcoding Full HD 1920x1080 MP4 (H.264, crf 16, preset slow, yuv420p, +faststart)...")
            subprocess.run(
                [
                    ffmpeg,
                    "-y",
                    "-i",
                    str(raw_webm),
                    "-c:v",
                    "libx264",
                    "-crf",
                    "16",
                    "-preset",
                    "slow",
                    "-pix_fmt",
                    "yuv420p",
                    "-movflags",
                    "+faststart",
                    "-an",
                    str(MP4_PATH),
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            mp4_dur = probe_duration_seconds(MP4_PATH)
            mp4_mb = MP4_PATH.stat().st_size / (1024 * 1024)
            print(f"MP4 saved: {MP4_PATH} ({mp4_dur:.1f}s, {mp4_mb:.2f} MB)")

            gif_start = max(0.0, min(mp4_dur * 0.45, mp4_dur - 14.0))
            gif_len = min(12.0, max(5.0, mp4_dur - gif_start))
            palette = video_tmp_dir / "palette.png"
            subprocess.run(
                [
                    ffmpeg,
                    "-y",
                    "-ss",
                    f"{gif_start:.1f}",
                    "-t",
                    f"{gif_len:.1f}",
                    "-i",
                    str(MP4_PATH),
                    "-vf",
                    "fps=8,scale=860:-1:flags=lanczos,palettegen=max_colors=96",
                    str(palette),
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            subprocess.run(
                [
                    ffmpeg,
                    "-y",
                    "-ss",
                    f"{gif_start:.1f}",
                    "-t",
                    f"{gif_len:.1f}",
                    "-i",
                    str(MP4_PATH),
                    "-i",
                    str(palette),
                    "-lavfi",
                    "fps=8,scale=860:-1:flags=lanczos[x];[x][1:v]paletteuse=dither=bayer:bayer_scale=3",
                    str(GIF_PATH),
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            gif_mb = GIF_PATH.stat().st_size / (1024 * 1024)
            if gif_mb >= 5.0:
                subprocess.run(
                    [
                        ffmpeg,
                        "-y",
                        "-ss",
                        f"{gif_start:.1f}",
                        "-t",
                        "9",
                        "-i",
                        str(MP4_PATH),
                        "-vf",
                        "fps=6,scale=720:-1:flags=lanczos,split[s0][s1];[s0]palettegen=max_colors=64[p];[s1][p]paletteuse",
                        str(GIF_PATH),
                    ],
                    check=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                )
                gif_mb = GIF_PATH.stat().st_size / (1024 * 1024)
            print(f"GIF saved: {GIF_PATH} ({gif_mb:.2f} MB)")
        else:
            fallback_webm = DEMO_OUT / "adhiksha_v1_live_walkthrough.webm"
            shutil.copy2(raw_webm, fallback_webm)
            print(f"ffmpeg not found; raw WebM saved to {fallback_webm}")

        return 1 if console_errors else 0
    except Exception:
        try:
            be_log_file.flush()
            tail = be_log_path.read_text(encoding="utf-8", errors="replace").splitlines()[-50:]
            print("=== BACKEND LOG TAIL ===")
            print("\n".join(tail))
        except Exception:
            pass
        raise
    finally:
        try:
            be_log_file.close()
        except Exception:
            pass
        for proc in ([fe, be] + list(reversed(mcp_procs))):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        for tmp_dir in (storage_dir, video_tmp_dir, download_tmp_dir):
            if tmp_dir.exists():
                shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
