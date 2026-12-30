"""Record a single-take, unedited, 1x real-time (~2.5-3.5 min) full walkthrough video of ADHIKSHA v1.0.

Outputs (when ffmpeg is installed):
  - docs/demo/adhiksha_v1_full_walkthrough.mp4 (H.264, yuv420p, +faststart, 1440x900)
  - docs/demo/adhiksha_preview.gif (< 5 MB highlight loop)

Runs against isolated temporary FastAPI + Next.js standalone servers with AUTH_MODE=required
and an ephemeral bootstrap officer password generated at runtime (zero hardcoded credentials).
"""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import Locator, Page, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
API_PORT = int(os.environ.get("WALKTHROUGH_API_PORT", "8000"))
WEB_PORT = int(os.environ.get("WALKTHROUGH_WEB_PORT", "3000"))
API_URL = f"http://127.0.0.1:{API_PORT}"
WEB_URL = f"http://localhost:{WEB_PORT}"
DEMO_OUT = ROOT / "docs" / "demo"
APK_FIXTURE = ROOT / "demo_fixtures" / "generated" / "kseb_bill_kyc_demo.apk"
MP4_PATH = DEMO_OUT / "adhiksha_v1_full_walkthrough.mp4"
GIF_PATH = DEMO_OUT / "adhiksha_preview.gif"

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
        width: 18px; height: 18px;
        margin: -9px 0 0 -9px;
        border-radius: 9999px;
        border: 2px solid #22d3ee;
        background: rgba(34, 211, 238, 0.22);
        box-shadow: 0 0 12px rgba(34, 211, 238, 0.65);
        pointer-events: none;
        z-index: 2147483647;
        transform: translate3d(-100px, -100px, 0);
        transition: width 0.08s ease, height 0.08s ease;
      }
      .__adh_ripple {
        position: fixed;
        width: 12px; height: 12px;
        margin: -6px 0 0 -6px;
        border-radius: 9999px;
        border: 2px solid #f59e0b;
        background: rgba(245, 158, 11, 0.25);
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


def wait_http(url: str, timeout: float = 35.0) -> None:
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
    with urllib.request.urlopen(req, timeout=25) as r:
        return json.loads(r.read().decode("utf-8"))


def wait_gate(case_id: str, gate_name: str, token: str, timeout_s: float = 40.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        c = api_json("GET", f"/api/v1/cases/{case_id}", token=token)
        gate = c.get("pending_hitl_gate") or {}
        if c["status"] == "awaiting_approval" and gate.get("gate_name") == gate_name:
            return
        time.sleep(0.35)
    raise TimeoutError(f"Timed out waiting for {case_id} gate {gate_name}")


def drive_case_to_completion(case_id: str, token: str, timeout_s: float = 90.0) -> None:
    deadline = time.monotonic() + timeout_s
    last_status = "unknown"
    last_err = None
    last_gate = None
    last_resume_at = 0.0
    while time.monotonic() < deadline:
        c = api_json("GET", f"/api/v1/cases/{case_id}", token=token)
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
            if gate_name and (gate_name != last_gate or (now - last_resume_at) > 5.0):
                body: dict[str, object] = {
                    "gate_name": gate_name,
                    "decision": "approve",
                    "officer_id": "KL-CYBERDOME-01",
                }
                if gate_name == "osint_approval_gate":
                    body["osint_hop_approval_scope"] = "up_to_max_depth"
                try:
                    api_json("POST", f"/api/v1/cases/{case_id}/resume", body, token=token)
                    print(f"[Scene 3] Approved {case_id} gate {gate_name}")
                    last_gate = gate_name
                    last_resume_at = now
                except Exception as exc:
                    print(f"[Scene 3] Retry approving {case_id} gate {gate_name}: {exc}")
        else:
            last_gate = None
        time.sleep(0.4)
    raise TimeoutError(f"Timed out waiting for {case_id} completion (last_status={last_status}, gate={last_gate}, error={last_err})")


def wait_done(case_id: str, token: str, timeout_s: float = 90.0) -> None:
    deadline = time.monotonic() + timeout_s
    last_status = "unknown"
    last_err = None
    while time.monotonic() < deadline:
        c = api_json("GET", f"/api/v1/cases/{case_id}", token=token)
        last_status = str(c.get("status"))
        last_err = c.get("error_message")
        if last_status in {"completed", "partial"}:
            return
        if last_status == "failed":
            raise RuntimeError(f"{case_id} failed: {last_err}")
        time.sleep(0.35)
    raise TimeoutError(f"Timed out waiting for {case_id} completion (last_status={last_status}, error={last_err})")


def prepare_standalone() -> None:
    standalone_next = ROOT / "frontend/.next/standalone/.next"
    static_src = ROOT / "frontend/.next/static"
    static_dst = standalone_next / "static"
    if static_src.is_dir():
        if static_dst.exists():
            shutil.rmtree(static_dst)
        shutil.copytree(static_src, static_dst)
    pub_src = ROOT / "frontend/public"
    pub_dst = ROOT / "frontend/.next/standalone/public"
    if pub_src.is_dir():
        if pub_dst.exists():
            shutil.rmtree(pub_dst)
        shutil.copytree(pub_src, pub_dst)


def move_to(page: Page, locator: Locator, steps: int = 16) -> tuple[float, float]:
    locator.scroll_into_view_if_needed()
    box = locator.bounding_box()
    if box is None:
        raise RuntimeError("Locator bounding box not found")
    tx = box["x"] + box["width"] / 2.0
    ty = box["y"] + box["height"] / 2.0
    page.mouse.move(tx, ty, steps=steps)
    page.wait_for_timeout(160)
    return tx, ty


def smooth_click(page: Page, locator: Locator, pause_ms: int = 550, steps: int = 16) -> None:
    tx, ty = move_to(page, locator, steps=steps)
    page.mouse.click(tx, ty)
    page.wait_for_timeout(pause_ms)


def smooth_type(page: Page, locator: Locator, text: str, delay_ms: int = 38, pause_ms: int = 300) -> None:
    tx, ty = move_to(page, locator, steps=14)
    page.mouse.click(tx, ty)
    page.wait_for_timeout(120)
    locator.fill("")
    page.keyboard.type(text, delay=delay_ms)
    page.wait_for_timeout(pause_ms)


def smooth_scroll(page: Page, total_y: int, step_px: int = 180, pause_ms: int = 120) -> None:
    direction = 1 if total_y >= 0 else -1
    remaining = abs(total_y)
    while remaining > 0:
        delta = min(remaining, step_px) * direction
        page.mouse.wheel(0, delta)
        remaining -= abs(delta)
        page.wait_for_timeout(pause_ms)


def find_amber_node_point(page: Page, canvas_box: dict[str, float]) -> tuple[float, float]:
    """Locate the amber-ringed #1 Weakest OPSEC Link node on the Cytoscape canvas."""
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
                # Amber OPSEC ring #F59E0B (tolerance for anti-aliasing / dark blend).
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
            [
                ffprobe,
                "-v",
                "error",
                "-show_entries",
                "format=duration",
                "-of",
                "default=noprint_wrappers=1:nokey=1",
                str(path),
            ],
            text=True,
        ).strip()
        return float(out)
    ffmpeg = resolve_ffmpeg()
    if ffmpeg:
        res = subprocess.run(
            [ffmpeg, "-i", str(path)],
            capture_output=True,
            text=True,
            check=False,
        )
        m = re.search(r"Duration:\s*(\d+):(\d+):(\d+(?:\.\d+)?)", res.stderr)
        if m:
            h, mins, secs = int(m.group(1)), int(m.group(2)), float(m.group(3))
            return h * 3600 + mins * 60 + secs
    return 0.0


def main() -> int:
    if not APK_FIXTURE.is_file():
        subprocess.run([sys.executable, "-m", "demo_fixtures.generator"], cwd=str(ROOT), check=True)

    DEMO_OUT.mkdir(parents=True, exist_ok=True)
    storage_dir = Path(tempfile.mkdtemp(prefix="adhiksha_walkthrough_"))
    video_tmp_dir = Path(tempfile.mkdtemp(prefix="adhiksha_pw_vid_"))
    download_tmp_dir = Path(tempfile.mkdtemp(prefix="adhiksha_dl_"))
    prepare_standalone()

    # Runtime-generated credentials (zero hardcoded secrets committed to git).
    boot_user = "si_cyberdome_pilot"
    boot_pass = f"Pilot-{secrets.token_urlsafe(12)}"
    jwt_secret = secrets.token_urlsafe(48)

    env_be = os.environ.copy()
    env_be.update(
        {
            "EXECUTION_MODE": "demo",
            "AUTH_MODE": "required",
            "JWT_SECRET_KEY": jwt_secret,
            "LOCAL_OFFICER_BOOTSTRAP_USER": boot_user,
            "LOCAL_OFFICER_BOOTSTRAP_PASSWORD": boot_pass,
            "LOCAL_OFFICER_BOOTSTRAP_BADGE": "KL-CYBERDOME-01",
            "LOCAL_OFFICER_BOOTSTRAP_NAME": "SI Arjun Nair",
            "MCP_TRANSPORT": "in_process",
            "LLM_PROVIDER": "mock_deterministic",
            "HITL_ENABLED": "true",
            "HITL_AUTO_APPROVE_DEMO": "false",
            "HITL_REQUIRE_PER_HOP": "true",
            "STORAGE_ROOT": str(storage_dir),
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

    be = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "adhiksha.main:app", "--host", "127.0.0.1", "--port", str(API_PORT)],
        cwd=str(ROOT),
        env=env_be,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    standalone_server = ROOT / "frontend/.next/standalone/server.js"
    if standalone_server.is_file():
        fe = subprocess.Popen(
            ["node", "server.js"],
            cwd=str(ROOT / "frontend/.next/standalone"),
            env=env_fe,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
    else:
        next_bin = ROOT / "frontend" / "node_modules" / "next" / "dist" / "bin" / "next"
        fe = subprocess.Popen(
            ["node", str(next_bin), "dev", "-H", "127.0.0.1", "-p", str(WEB_PORT)],
            cwd=str(ROOT / "frontend"),
            env=env_fe,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )

    console_errors: list[str] = []
    raw_webm: Path | None = None
    t_start = time.monotonic()

    try:
        wait_http(f"{API_URL}/api/v1/health", 35)
        wait_http(f"{WEB_URL}/login", 35)

        # Pre-sign initial Ed25519 genesis ledger anchor and grab API token solely for coordinating DEMO-2026-002/003 completion.
        login_res = api_json("POST", "/api/v1/auth/login", {"username": boot_user, "password": boot_pass})
        api_token = str(login_res["access_token"])
        api_json("POST", "/api/v1/ledger/anchors/sign", token=api_token)

        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(
                viewport={"width": 1440, "height": 900},
                color_scheme="dark",
                accept_downloads=True,
                record_video_dir=str(video_tmp_dir),
                record_video_size={"width": 1440, "height": 900},
            )
            context.add_init_script(CURSOR_INIT_SCRIPT)
            page = context.new_page()

            def on_console(m) -> None:
                if m.type == "error":
                    # Ignore expected unauthenticated 401 probe before Scene 1 sign-in completes.
                    if "401" in m.text and "/login" in page.url:
                        return
                    console_errors.append(f"{page.url}: {m.text}")

            page.on("console", on_console)

            # ------------------------------------------------------------------
            # SCENE 1: Real Officer Sign-In (/login) via BFF HttpOnly cookie
            # ------------------------------------------------------------------
            print("[Scene 1] Real Officer Sign-In (/login)")
            page.goto(f"{WEB_URL}/login", wait_until="networkidle")
            page.wait_for_timeout(1800)
            smooth_type(page, page.get_by_label("Officer Username"), boot_user, delay_ms=48, pause_ms=450)
            smooth_type(page, page.get_by_label("Password"), boot_pass, delay_ms=30, pause_ms=550)
            smooth_click(page, page.get_by_role("button", name="Sign In to War Room"), pause_ms=1200)
            page.wait_for_url(f"{WEB_URL}/", timeout=20000)
            page.wait_for_load_state("networkidle")
            page.wait_for_timeout(2400)
            # Hover over verified officer badge in Top Command Bar.
            badge = page.locator("header").get_by_text("KL-CYBERDOME-01").first
            if badge.count() > 0:
                move_to(page, badge, steps=20)
                page.wait_for_timeout(1800)

            # ------------------------------------------------------------------
            # SCENE 2: Real Live Evidence Upload (/) with WebCrypto SHA-256
            # ------------------------------------------------------------------
            print("[Scene 2] Real Live Evidence Upload (kseb_bill_kyc_demo.apk)")
            file_input = page.locator('input[type="file"]').first
            dropzone = page.get_by_text("Evidence Vault Dropzone").first
            move_to(page, dropzone, steps=18)
            page.wait_for_timeout(500)
            file_input.set_input_files(str(APK_FIXTURE))
            page.wait_for_timeout(2200)  # Let viewer see live client-side WebCrypto SHA-256 appear.
            smooth_type(page, page.get_by_label("Case Title", exact=True), "Fake KSEB KYC Stealer (Live Intake)", delay_ms=32, pause_ms=350)
            smooth_type(page, page.get_by_label("Investigating Unit", exact=True), "Kerala Police Cyberdome", delay_ms=30, pause_ms=350)
            priority_sel = page.locator("label").filter(has_text="Priority").locator("select").first
            smooth_click(page, priority_sel, pause_ms=250)
            priority_sel.select_option("critical")
            page.wait_for_timeout(600)
            smooth_type(
                page,
                page.get_by_label("FIR / Complaint Summary (Optional)", exact=True),
                "FIR 2026/KD-104: Victim received WhatsApp APK requesting electricity KYC.",
                delay_ms=22,
                pause_ms=700,
            )
            smooth_click(page, page.get_by_role("button", name="Vault & Launch Investigation"), pause_ms=1400)
            page.wait_for_url("**/cases/**", timeout=20000)
            page.wait_for_load_state("networkidle")
            page.wait_for_timeout(3200)

            # ------------------------------------------------------------------
            # SCENE 3: Full 3-Case Syndicate & Live War Room (HITL Gates #1 & #2)
            # ------------------------------------------------------------------
            print("[Scene 3] Load 3-Case Syndicate & Walk Live War Room HITL Gates")
            smooth_click(page, page.get_by_role("link", name="Adapters & System"), pause_ms=1400)
            page.wait_for_load_state("networkidle")
            smooth_click(page, page.get_by_text("Training & Simulation Sandbox"), pause_ms=1200)
            smooth_scroll(page, 280)
            page.wait_for_timeout(1200)
            smooth_click(page, page.get_by_role("button", name="Load Safe Demo Syndicate (All 3)"), pause_ms=1000)
            page.wait_for_url("**/cases/DEMO-2026-001", timeout=25000)

            wait_gate("DEMO-2026-001", "osint_approval_gate", api_token, timeout_s=40.0)
            page.wait_for_timeout(3500)  # Let real WebSocket events stream live!

            # Expand a raw JSON tool envelope in the stream.
            first_env = page.locator("section details summary").first
            if first_env.count() > 0:
                smooth_click(page, first_env, pause_ms=2200)

            # Toggle Anti-Canary HITL Gate #1 scope radio & click Approve & Resume!
            scope_radio = page.get_by_text("Authorize passive follow-up hops up to max depth").first
            smooth_click(page, scope_radio, pause_ms=1500)
            note_box = page.get_by_placeholder("e.g., Authorized passive OSINT scope for FIR #2026-01")
            if note_box.count() > 0:
                smooth_type(page, note_box, "Authorized passive OSINT hops for SYNDICATE-DEMO-01", delay_ms=25, pause_ms=500)
            smooth_click(page, page.get_by_role("button", name="Approve & Resume"), pause_ms=1200)

            # Wait for HITL Gate #2.
            wait_gate("DEMO-2026-001", "legal_notice_approval_gate", api_token, timeout_s=45.0)
            page.wait_for_timeout(2800)
            smooth_click(page, page.get_by_role("button", name="Approve & Resume"), pause_ms=1500)
            wait_done("DEMO-2026-001", api_token, timeout_s=45.0)
            page.wait_for_timeout(1600)

            # Complete DEMO-2026-002 & DEMO-2026-003 via authenticated API so SYNDICATE-DEMO-01 clusters cleanly!
            for cid in ("DEMO-2026-002", "DEMO-2026-003"):
                print(f"[Scene 3] Completing {cid} via API...")
                drive_case_to_completion(cid, api_token, timeout_s=90.0)
                print(f"[Scene 3] {cid} completed.")

            api_json("POST", "/api/v1/ledger/anchors/sign", token=api_token)
            page.wait_for_timeout(1500)

            # ------------------------------------------------------------------
            # SCENE 4: All 5 Forensics Tabs (/forensics)
            # ------------------------------------------------------------------
            print("[Scene 4] All 5 Forensics Tabs")
            smooth_click(page, page.get_by_role("link", name="RE / OCR / OSINT"), pause_ms=1800)
            page.wait_for_load_state("networkidle")
            page.wait_for_timeout(1800)
            smooth_scroll(page, 620)
            page.wait_for_timeout(1800)
            smooth_scroll(page, -620)
            page.wait_for_timeout(700)

            # OSINT Pivot Log (clean depth 0 & 1 — zero XML/loopback noise!)
            smooth_click(page, page.get_by_role("tab", name="OSINT Pivot Log"), pause_ms=2200)
            smooth_scroll(page, 500)
            page.wait_for_timeout(1800)
            smooth_scroll(page, -500)

            # Injection Firewall (DEMO-2026-001)
            smooth_click(page, page.get_by_role("tab", name="Injection Firewall"), pause_ms=2600)
            smooth_scroll(page, 360)
            page.wait_for_timeout(1600)

            # DEMO-2026-002 Web Detonation
            page.goto(f"{WEB_URL}/cases/DEMO-2026-002/forensics", wait_until="networkidle")
            page.wait_for_timeout(2400)
            smooth_scroll(page, 420)
            page.wait_for_timeout(1600)

            # DEMO-2026-003 Screenshot OCR
            page.goto(f"{WEB_URL}/cases/DEMO-2026-003/forensics", wait_until="networkidle")
            page.wait_for_timeout(1200)
            smooth_click(page, page.get_by_role("tab", name="Screenshot OCR"), pause_ms=2800)
            smooth_scroll(page, 380)
            page.wait_for_timeout(1800)

            # ------------------------------------------------------------------
            # SCENE 5: Live Interactive Syndicate Graph (/graph)
            # ------------------------------------------------------------------
            print("[Scene 5] Interactive Syndicate Graph (SYNDICATE-DEMO-01)")
            page.goto(f"{WEB_URL}/cases/DEMO-2026-001/graph", wait_until="networkidle")
            page.wait_for_timeout(3200)
            smooth_click(page, page.get_by_role("button", name="Concentric"), pause_ms=2200)
            smooth_click(page, page.get_by_role("button", name="Breadthfirst"), pause_ms=2200)
            smooth_click(page, page.get_by_role("button", name="Force"), pause_ms=2200)

            search_input = page.get_by_placeholder("Find node / UPI / IP…")
            smooth_type(page, search_input, "DEMO0000101", delay_ms=55, pause_ms=1800)
            search_input.fill("")
            page.wait_for_timeout(1000)

            opsec_btn = page.get_by_role("button", name="OPSEC Path")
            if opsec_btn.count() > 0:
                smooth_click(page, opsec_btn, pause_ms=2000)

            # Click the #1 Weakest OPSEC Link node (amber ring) on the canvas to open NodeEvidenceDrawer!
            canvas_el = page.locator('[aria-label="Interactive Syndicate Knowledge Graph"]').first
            cbox = canvas_el.bounding_box()
            if cbox is not None:
                ax, ay = find_amber_node_point(page, cbox)
                page.mouse.move(ax, ay, steps=22)
                page.wait_for_timeout(300)
                page.mouse.click(ax, ay)
                page.wait_for_timeout(2800)

            # Trigger real PNG export download!
            with page.expect_download(timeout=15000) as dl_png:
                smooth_click(page, page.get_by_role("button", name="PNG"), pause_ms=800)
            dl_png.value.save_as(str(download_tmp_dir / dl_png.value.suggested_filename))
            page.wait_for_timeout(1600)

            # ------------------------------------------------------------------
            # SCENE 6: Action Plan, Live Sign-Off & Real PDF/JSON/STIX Exports
            # ------------------------------------------------------------------
            print("[Scene 6] Action Plan, Draft Notice Toggle, Sign-Off & Exports")
            page.goto(f"{WEB_URL}/cases/DEMO-2026-001/action-plan", wait_until="networkidle")
            page.wait_for_timeout(2400)
            smooth_scroll(page, 520)
            page.wait_for_timeout(2000)

            # Scroll to draft BNSS Sec 94 notice viewer
            notice_banner = page.get_by_text("DRAFT — REQUIRES INVESTIGATING OFFICER APPROVAL").first
            notice_banner.scroll_into_view_if_needed()
            page.wait_for_timeout(2600)

            smooth_click(page, page.get_by_role("button", name="Raw MD"), pause_ms=2000)
            smooth_click(page, page.get_by_role("button", name="Preview"), pause_ms=2200)

            # Record live officer sign-off (JWT-bound!)
            smooth_click(page, page.get_by_role("button", name="Record Sign-Off"), pause_ms=2500)

            # Scroll back up to export bar and trigger real PDF, JSON, and STIX 2.1 downloads!
            smooth_scroll(page, -1400)
            page.wait_for_timeout(1000)
            for label in ("PDF (BSA Sec 63)", "Evidence JSON", "STIX 2.1 Bundle"):
                with page.expect_download(timeout=30000) as dl_info:
                    smooth_click(page, page.get_by_role("button", name=label), pause_ms=900)
                dl_info.value.save_as(str(download_tmp_dir / dl_info.value.suggested_filename))
                page.wait_for_timeout(1100)

            # ------------------------------------------------------------------
            # SCENE 7: Cryptographic Ledger (/ledger), Ctrl+K Palette & /settings
            # ------------------------------------------------------------------
            print("[Scene 7] Audit Ledger, Command Palette (Ctrl+K) & /settings")
            smooth_click(page, page.get_by_role("link", name="Audit Ledger"), pause_ms=1600)
            page.wait_for_load_state("networkidle")
            page.wait_for_timeout(1600)
            smooth_click(page, page.get_by_role("button", name="Verify Full Hash Chain"), pause_ms=2600)
            smooth_scroll(page, 400)
            page.wait_for_timeout(1400)

            # Open Quick-Jump Command Palette via real Ctrl+K shortcut!
            page.keyboard.press("Control+k")
            page.wait_for_timeout(2400)
            page.keyboard.press("Escape")
            page.wait_for_timeout(800)

            # Finish on /settings showing live v1.0 diagnostics & FastMCP Adapter Matrix
            smooth_click(page, page.get_by_role("link", name="Adapters & System"), pause_ms=1600)
            page.wait_for_load_state("networkidle")
            page.wait_for_timeout(3200)
            smooth_scroll(page, 260)
            page.wait_for_timeout(2200)

            video = page.video
            context.close()
            browser.close()
            if video is not None:
                raw_webm = Path(video.path())

        elapsed = time.monotonic() - t_start
        print(f"Raw capture elapsed: {elapsed:.1f}s | Console errors: {len(console_errors)}")
        for err in console_errors:
            print("CONSOLE_ERROR:", err)

        if raw_webm is None or not raw_webm.is_file():
            raise RuntimeError("Playwright did not produce a recorded video file.")

        ffmpeg = resolve_ffmpeg()
        if ffmpeg:
            print("Transcoding unedited 1x MP4 (H.264, yuv420p, +faststart)...")
            subprocess.run(
                [
                    ffmpeg,
                    "-y",
                    "-i",
                    str(raw_webm),
                    "-c:v",
                    "libx264",
                    "-preset",
                    "medium",
                    "-crf",
                    "23",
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

            # Generate concise < 5 MB highlight GIF loop for README.md (skip initial sign-in idle, sample crisp 20s slice across War Room/Graph).
            # Note: GIF is strictly a short preview loop; MP4 above is 100% unedited 1x real-time.
            gif_start = max(0.0, min(mp4_dur * 0.42, mp4_dur - 16.0))
            gif_len = min(14.0, max(5.0, mp4_dur - gif_start))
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
                # Re-encode tighter palette/width if needed to stay strictly < 5 MB.
                subprocess.run(
                    [
                        ffmpeg,
                        "-y",
                        "-ss",
                        f"{gif_start:.1f}",
                        "-t",
                        "10",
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
            fallback_webm = DEMO_OUT / "adhiksha_v1_full_walkthrough.webm"
            shutil.copy2(raw_webm, fallback_webm)
            print(f"ffmpeg not found; raw WebM saved to {fallback_webm}")

        return 1 if console_errors else 0
    finally:
        for proc in (fe, be):
            if proc.poll() is None:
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
