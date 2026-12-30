"""Harmless local synthetic phishing server for EXECUTION_MODE=demo testing."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse

STATIC_DIR = Path(__file__).parent / "static"

app = FastAPI(title="ADHIKSHA Safe Demo Phish Server", docs_url=None, redoc_url=None)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "mode": "synthetic_safe_demo"}


@app.get("/echallan-redirect")
def echallan_redirect() -> RedirectResponse:
    return RedirectResponse(url="/echallan-pay", status_code=302)


@app.get("/echallan-pay")
def echallan_pay() -> FileResponse:
    return FileResponse(STATIC_DIR / "echallan.html", media_type="text/html")


@app.get("/kseb-kyc")
def kseb_kyc() -> FileResponse:
    return FileResponse(STATIC_DIR / "kseb.html", media_type="text/html")


@app.get("/favicon.ico")
def favicon() -> FileResponse:
    return FileResponse(STATIC_DIR / "favicon.svg", media_type="image/svg+xml")


@app.post("/api/exfil")
def exfil_noop() -> JSONResponse:
    # Deliberate noop — never stores or logs submitted form data.
    return JSONResponse({"status": "noop_synthetic_demo", "stored": False})
