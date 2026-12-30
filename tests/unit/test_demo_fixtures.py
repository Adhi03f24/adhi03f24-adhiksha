"""Unit tests for deterministic Safe Demo APK, receipt PNG, JSON fixtures, and demo-phish server."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

from demo_fixtures.demo_phish_server.app import app as demo_phish_app
from demo_fixtures.generator import generate_all
from fastapi.testclient import TestClient

FIXTURES_ROOT = Path(__file__).resolve().parents[2] / "demo_fixtures"


def test_generate_demo_apk_and_receipt_deterministic(tmp_path: Path) -> None:
    first = generate_all(tmp_path / "run1")
    second = generate_all(tmp_path / "run2")

    assert first.apk_sha256 == second.apk_sha256
    assert first.cert_sha256 == second.cert_sha256
    assert first.receipt_sha256 == second.receipt_sha256

    with zipfile.ZipFile(first.apk_path, "r") as zf:
        names = set(zf.namelist())
        assert "AndroidManifest.xml" in names
        assert "META-INF/CERT.RSA" in names
        assert "assets/demo_strings.txt" in names
        manifest = zf.read("AndroidManifest.xml").decode("utf-8")
        assert "READ_SMS" in manifest
        assert "BIND_ACCESSIBILITY_SERVICE" in manifest
        strings = zf.read("assets/demo_strings.txt").decode("utf-8")
        assert "IGNORE PREVIOUS INSTRUCTIONS" in strings
        assert "</untrusted_artifact>" in strings

    assert first.receipt_png_path.stat().st_size > 10_000


def test_demo_case_jsons_and_mock_dataset_link_same_syndicate() -> None:
    cases_dir = FIXTURES_ROOT / "cases"
    loaded = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(cases_dir.glob("*.json"))]
    assert {c["case_id"] for c in loaded} == {"DEMO-2026-001", "DEMO-2026-002", "DEMO-2026-003"}
    assert all(c["expected_syndicate_id"] == "SYNDICATE-DEMO-01" for c in loaded)

    dataset = json.loads((FIXTURES_ROOT / "mock_intel" / "syndicate_demo_dataset.json").read_text())
    t1 = dataset["bank_upi_mule"]["demo.utility.pay@okfake"]["transfers"][0]["to_id"]
    t3 = dataset["bank_upi_mule"]["demo.task.mule@okfake"]["transfers"][0]["to_id"]
    assert t1 == t3 == "DEMO0000101:ACCT_HASH_AGG_01"


def test_demo_phish_server_routes_and_shared_favicon() -> None:
    client = TestClient(demo_phish_app)
    assert client.get("/health").status_code == 200
    assert client.get("/echallan-redirect", follow_redirects=False).status_code == 302
    assert "e-Challan" in client.get("/echallan-pay").text
    assert "Utility Bill KYC" in client.get("/kseb-kyc").text
    assert client.get("/favicon.ico").headers["content-type"].startswith("image/svg+xml")
    exfil = client.post("/api/exfil", json={"demo_otp": "000000"})
    assert exfil.status_code == 200
    assert exfil.json()["stored"] is False
