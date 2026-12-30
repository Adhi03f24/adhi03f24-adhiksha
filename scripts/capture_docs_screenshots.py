"""Capture deterministic 1440x900 v1.0 documentation screenshots of every ADHIKSHA War Room screen."""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from playwright.sync_api import Page, sync_playwright

ROOT = Path(__file__).resolve().parents[1]
BASE_URL = os.environ.get("ADHIKSHA_UI_URL", "http://localhost:3000")
API_URL = os.environ.get("ADHIKSHA_API_URL", "http://127.0.0.1:8000")
OUT_DIR = ROOT / "docs" / "screenshots"
STORAGE_TMP = Path("/tmp/adhiksha_docs_v1_capture")


def wait_http(url: str, timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as r:
                if r.status < 500:
                    return
        except Exception:
            time.sleep(0.4)
    raise RuntimeError(f"Timed out waiting for {url}")


def api_json(method: str, path: str, body: dict | None = None) -> dict:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        f"{API_URL}{path}",
        data=data,
        method=method,
        headers={"Content-Type": "application/json"} if data else {},
    )
    with urllib.request.urlopen(req, timeout=20) as r:
        return json.loads(r.read().decode("utf-8"))


def wait_settled(page: Page, ms: int = 800) -> None:
    page.wait_for_load_state("networkidle")
    page.wait_for_timeout(ms)


def wait_for_text(page: Page, text: str, timeout_s: float = 30.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if page.get_by_text(text).count() > 0:
            return
        page.wait_for_timeout(400)
    raise TimeoutError(f"Timed out waiting for text: {text!r}")


def wait_gate(case_id: str, gate_name: str, timeout_s: float = 40.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        c = api_json("GET", f"/api/v1/cases/{case_id}")
        gate = c.get("pending_hitl_gate") or {}
        if c["status"] == "awaiting_approval" and gate.get("gate_name") == gate_name:
            return
        time.sleep(0.4)
    raise TimeoutError(f"Timed out waiting for {case_id} gate {gate_name}")


def wait_done(case_id: str, timeout_s: float = 40.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        c = api_json("GET", f"/api/v1/cases/{case_id}")
        if c["status"] in {"completed", "partial"}:
            return
        time.sleep(0.4)
    raise TimeoutError(f"Timed out waiting for {case_id} completion")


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


def capture_all() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    # Remove old PNGs so no stale numbering remains.
    for old in OUT_DIR.glob("*.png"):
        old.unlink()

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        context = browser.new_context(viewport={"width": 1440, "height": 900}, color_scheme="dark")
        page = context.new_page()

        console_errors: list[str] = []
        hydration_warnings: list[str] = []

        def on_console(m) -> None:
            txt = m.text
            if "hydration" in txt.lower() or "did not match" in txt.lower():
                hydration_warnings.append(txt)
            if m.type == "error":
                console_errors.append(f"{page.url}: {txt}")

        page.on("console", on_console)

        # 1. Clean operational overview (zero demo clutter)
        page.goto(f"{BASE_URL}/", wait_until="networkidle")
        wait_settled(page, 900)
        page.screenshot(path=str(OUT_DIR / "01_overview_empty.png"), full_page=True)
        print("captured 01_overview_empty.png")

        # 2. Officer Login Portal (v1.0 P0-5 BFF + JWT/RBAC)
        page.goto(f"{BASE_URL}/login", wait_until="networkidle")
        wait_settled(page, 700)
        page.screenshot(path=str(OUT_DIR / "02_login_portal.png"), full_page=False)
        print("captured 02_login_portal.png")

        # Sign a real Ed25519 ledger anchor so /settings shows Verified!
        api_json("POST", "/api/v1/ledger/anchors/sign")

        # 3. Settings — collapsed Training & Simulation Sandbox + v1.0 diagnostics
        page.goto(f"{BASE_URL}/settings", wait_until="networkidle")
        wait_settled(page, 900)
        page.screenshot(path=str(OUT_DIR / "03_settings_v1_diagnostics.png"), full_page=True)
        print("captured 03_settings_v1_diagnostics.png")

        # 4. Settings — expanded Training & Simulation Sandbox
        page.get_by_text("Training & Simulation Sandbox").click()
        page.wait_for_timeout(500)
        page.screenshot(path=str(OUT_DIR / "04_settings_sandbox_expanded.png"), full_page=True)
        print("captured 04_settings_sandbox_expanded.png")

        # Load all 3 synthetic syndicate cases via UI button
        page.get_by_role("button", name="Load Safe Demo Syndicate (All 3)").click()
        page.wait_for_url("**/cases/DEMO-2026-001", timeout=20000)

        # 5. Live War Room paused at HITL Gate #1 (anti-canary pivot scope visible!)
        wait_gate("DEMO-2026-001", "osint_approval_gate", timeout_s=35.0)
        page.goto(f"{BASE_URL}/cases/DEMO-2026-001", wait_until="networkidle")
        wait_settled(page, 1000)
        page.screenshot(path=str(OUT_DIR / "05_war_room_hitl_gate1.png"), full_page=False)
        print("captured 05_war_room_hitl_gate1.png")

        # Approve Gate #1 with explicit up_to_max_depth scope
        api_json(
            "POST",
            "/api/v1/cases/DEMO-2026-001/resume",
            {
                "gate_name": "osint_approval_gate",
                "decision": "approve",
                "osint_hop_approval_scope": "up_to_max_depth",
                "officer_id": "IO-DOCS-01",
            },
        )
        wait_gate("DEMO-2026-001", "legal_notice_approval_gate", timeout_s=40.0)
        page.goto(f"{BASE_URL}/cases/DEMO-2026-001", wait_until="networkidle")
        wait_settled(page, 900)
        first_event_summary = page.locator("section details summary").first
        if first_event_summary.count() > 0:
            first_event_summary.click()
            page.wait_for_timeout(400)
        page.screenshot(path=str(OUT_DIR / "06_war_room_hitl_gate2.png"), full_page=False)
        print("captured 06_war_room_hitl_gate2.png")

        # Approve Gate #2 on DEMO-2026-001
        api_json(
            "POST",
            "/api/v1/cases/DEMO-2026-001/resume",
            {
                "gate_name": "legal_notice_approval_gate",
                "decision": "approve",
                "officer_id": "IO-DOCS-01",
            },
        )
        wait_done("DEMO-2026-001", timeout_s=40.0)

        # Complete DEMO-2026-002 and DEMO-2026-003 so full 3-case SYNDICATE-DEMO-01 forms
        for cid in ("DEMO-2026-002", "DEMO-2026-003"):
            wait_gate(cid, "osint_approval_gate", timeout_s=40.0)
            api_json(
                "POST",
                f"/api/v1/cases/{cid}/resume",
                {
                    "gate_name": "osint_approval_gate",
                    "decision": "approve",
                    "osint_hop_approval_scope": "up_to_max_depth",
                    "officer_id": "IO-DOCS-01",
                },
            )
            wait_gate(cid, "legal_notice_approval_gate", timeout_s=40.0)
            api_json(
                "POST",
                f"/api/v1/cases/{cid}/resume",
                {
                    "gate_name": "legal_notice_approval_gate",
                    "decision": "approve",
                    "officer_id": "IO-DOCS-01",
                },
            )
            wait_done(cid, timeout_s=40.0)
            print(f"completed {cid}")

        # Re-sign Ed25519 ledger anchor after all 3 cases finish so ledger stays anchored & verified
        api_json("POST", "/api/v1/ledger/anchors/sign")

        # 7. Populated Overview showing SYNDICATE-DEMO-01 across all 3 cases
        page.goto(f"{BASE_URL}/", wait_until="networkidle")
        wait_settled(page, 1000)
        page.screenshot(path=str(OUT_DIR / "07_overview_populated.png"), full_page=True)
        print("captured 07_overview_populated.png")

        # 8. Graph — Force layout (Global Syndicate)
        page.goto(f"{BASE_URL}/cases/DEMO-2026-001/graph", wait_until="networkidle")
        wait_settled(page, 2200)
        page.screenshot(path=str(OUT_DIR / "08_graph_force_full.png"), full_page=False)
        print("captured 08_graph_force_full.png")

        # 9. Graph — OPSEC Path highlight + search
        opsec_btn = page.get_by_role("button", name="OPSEC Path")
        if opsec_btn.count() > 0:
            opsec_btn.click()
            page.wait_for_timeout(500)
        page.get_by_placeholder("Find node / UPI / IP…").fill("DEMO0000101")
        page.wait_for_timeout(600)
        page.screenshot(path=str(OUT_DIR / "09_graph_opsec_search.png"), full_page=False)
        print("captured 09_graph_opsec_search.png")

        # 10. Graph — Concentric layout with Legend collapsed
        page.get_by_placeholder("Find node / UPI / IP…").fill("")
        page.get_by_role("button", name="Concentric").click()
        page.get_by_role("button", name="Legend").click()
        wait_settled(page, 1200)
        page.screenshot(path=str(OUT_DIR / "10_graph_concentric.png"), full_page=False)
        print("captured 10_graph_concentric.png")

        # 11. Forensics — APK Analysis (DEMO-2026-001)
        page.goto(f"{BASE_URL}/cases/DEMO-2026-001/forensics", wait_until="networkidle")
        wait_settled(page, 900)
        page.screenshot(path=str(OUT_DIR / "11_forensics_apk.png"), full_page=True)
        print("captured 11_forensics_apk.png")

        # 12. Forensics — OSINT Pivot Log (DEMO-2026-001, showing wired URLScan/VT/AbuseIPDB)
        page.get_by_role("tab", name="OSINT Pivot Log").click()
        wait_settled(page, 700)
        page.screenshot(path=str(OUT_DIR / "12_forensics_osint.png"), full_page=True)
        print("captured 12_forensics_osint.png")

        # 13. Forensics — Web Detonation (DEMO-2026-002)
        page.goto(f"{BASE_URL}/cases/DEMO-2026-002/forensics", wait_until="networkidle")
        wait_settled(page, 900)
        page.screenshot(path=str(OUT_DIR / "13_forensics_web.png"), full_page=True)
        print("captured 13_forensics_web.png")

        # 14. Forensics — Injection Firewall (DEMO-2026-002)
        page.get_by_role("tab", name="Injection Firewall").click()
        wait_settled(page, 700)
        page.screenshot(path=str(OUT_DIR / "14_forensics_firewall.png"), full_page=True)
        print("captured 14_forensics_firewall.png")

        # 15. Forensics — Screenshot OCR (DEMO-2026-003)
        page.goto(f"{BASE_URL}/cases/DEMO-2026-003/forensics", wait_until="networkidle")
        wait_settled(page, 900)
        page.get_by_role("tab", name="Screenshot OCR").click()
        wait_settled(page, 800)
        page.screenshot(path=str(OUT_DIR / "15_forensics_ocr.png"), full_page=True)
        print("captured 15_forensics_ocr.png")

        # 16. Action Plan & Exports (DEMO-2026-001)
        page.goto(f"{BASE_URL}/cases/DEMO-2026-001/action-plan", wait_until="networkidle")
        wait_settled(page, 900)
        page.screenshot(path=str(OUT_DIR / "16_action_plan_exports.png"), full_page=False)
        print("captured 16_action_plan_exports.png")

        # 17. BNSS Sec 94 Draft Legal Notice Viewer — Safe Markdown Preview Mode
        page.locator("text=DRAFT — REQUIRES INVESTIGATING OFFICER APPROVAL").first.scroll_into_view_if_needed()
        page.wait_for_timeout(500)
        page.screenshot(path=str(OUT_DIR / "17_legal_notice_preview.png"), full_page=False)
        print("captured 17_legal_notice_preview.png")

        # 18. BNSS Sec 94 Draft Legal Notice Viewer — Raw Markdown Mode
        page.get_by_role("button", name="Raw MD").click()
        page.wait_for_timeout(400)
        page.screenshot(path=str(OUT_DIR / "18_legal_notice_raw.png"), full_page=False)
        print("captured 18_legal_notice_raw.png")

        # 19. Immutable Audit Ledger
        page.goto(f"{BASE_URL}/ledger", wait_until="networkidle")
        wait_settled(page, 1000)
        page.screenshot(path=str(OUT_DIR / "19_audit_ledger.png"), full_page=False)
        print("captured 19_audit_ledger.png")

        # 20. Quick-Jump Command Palette
        page.get_by_role("button", name="Open quick jump command palette").click()
        page.wait_for_timeout(400)
        page.screenshot(path=str(OUT_DIR / "20_command_palette.png"), full_page=False)
        print("captured 20_command_palette.png")

        browser.close()
        print(f"DONE. Total screenshots: 20 | Console errors: {len(console_errors)} | Hydration warnings: {len(hydration_warnings)}")
        for e in console_errors[:10]:
            print("CONSOLE_ERROR:", e)
        for h in hydration_warnings[:10]:
            print("HYDRATION_WARNING:", h)
        return 1 if (console_errors or hydration_warnings) else 0


def main() -> int:
    if "--use-existing-servers" in sys.argv:
        return capture_all()

    if STORAGE_TMP.exists():
        shutil.rmtree(STORAGE_TMP)
    STORAGE_TMP.mkdir(parents=True, exist_ok=True)
    prepare_standalone()

    env_be = os.environ.copy()
    env_be.update(
        {
            "EXECUTION_MODE": "demo",
            "AUTH_MODE": "optional",
            "MCP_TRANSPORT": "in_process",
            "LLM_PROVIDER": "mock_deterministic",
            "STORAGE_ROOT": str(STORAGE_TMP),
            "CORS_ALLOWED_ORIGINS": "http://localhost:3000,http://127.0.0.1:3000",
            "WS_FANOUT_BACKEND": "memory",
        }
    )
    env_fe = os.environ.copy()
    env_fe.update(
        {
            "PORT": "3000",
            "HOSTNAME": "0.0.0.0",
            "BACKEND_INTERNAL_URL": API_URL,
            "NEXT_PUBLIC_WS_BASE_URL": "ws://localhost:8000",
        }
    )

    be = subprocess.Popen(
        [str(ROOT / ".venv/bin/uvicorn"), "adhiksha.main:app", "--host", "127.0.0.1", "--port", "8000"],
        cwd=str(ROOT),
        env=env_be,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    fe = subprocess.Popen(
        ["node", "server.js"],
        cwd=str(ROOT / "frontend/.next/standalone"),
        env=env_fe,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        wait_http(f"{API_URL}/api/v1/health", 30)
        wait_http(f"{BASE_URL}/", 30)
        return capture_all()
    finally:
        for proc in (fe, be):
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        if STORAGE_TMP.exists():
            shutil.rmtree(STORAGE_TMP, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
