"""Unit tests for packer false-positive fix, provenance schema, and upload magic-byte checks."""

from __future__ import annotations

import secrets
from pathlib import Path

from fastapi.testclient import TestClient
from mcp_servers.mcp_apk_re.packer_detector import detect_packer

from adhiksha.config import Settings
from adhiksha.main import create_app
from adhiksha.schemas.analysis import APKAnalysisResult


def _high_entropy_blob(size: int = 8192) -> bytes:
    return secrets.token_bytes(size)


def test_benign_react_native_and_flutter_do_not_trigger_encrypted_asset_loader() -> None:
    enc = _high_entropy_blob(8192)
    normal_dex = b"dex\n035\x00" + (b"class Lcom/app/Main;" * 8000)

    rn = detect_packer(
        entry_names=[
            "AndroidManifest.xml",
            "classes.dex",
            "classes2.dex",
            "assets/index.android.bundle",
            "lib/arm64-v8a/libhermes.so",
            "lib/arm64-v8a/libreactnative.so",
            "assets/fonts/Inter.ttf",
            "assets/custom_cache.bin",
        ],
        dex_blobs=[("classes.dex", normal_dex), ("classes2.dex", normal_dex)],
        asset_blobs=[
            ("assets/index.android.bundle", enc),
            ("assets/fonts/Inter.ttf", enc),
            ("assets/custom_cache.bin", enc),
        ],
    )
    assert rn.packer_detected is False
    assert rn.packer_family is None

    fl = detect_packer(
        entry_names=[
            "AndroidManifest.xml",
            "classes.dex",
            "lib/arm64-v8a/libflutter.so",
            "lib/arm64-v8a/libapp.so",
            "assets/flutter_assets/kernel_blob.bin",
        ],
        dex_blobs=[("classes.dex", normal_dex)],
        asset_blobs=[("assets/flutter_assets/kernel_blob.bin", enc)],
    )
    assert fl.packer_detected is False
    assert fl.packer_family is None


def test_stub_dex_with_encrypted_payload_still_triggers_encrypted_asset_loader() -> None:
    stub_dex = b"dex\n035\x00" + (b"\x00" * 2048)  # Tiny stub (< 120 KB)
    payload = _high_entropy_blob(8192)

    res = detect_packer(
        entry_names=["AndroidManifest.xml", "classes.dex", "assets/payload.dat"],
        dex_blobs=[("classes.dex", stub_dex)],
        asset_blobs=[("assets/payload.dat", payload)],
    )
    assert res.packer_detected is True
    assert res.packer_family == "Encrypted Asset Loader"
    assert any("assets/payload.dat" in a for a in res.high_entropy_assets)


def test_apk_analysis_result_carries_websocket_urls_and_provenance() -> None:
    model = APKAnalysisResult(
        artifact_id="art_1",
        sha256="a" * 64,
        package_name="com.scam.ws",
        decompiler_used="androguard_fallback",
        risk_score=85,
        hardcoded_urls=["https://c2.invalid/api"],
        websocket_urls=["wss://c2.invalid/ws"],
        ioc_provenance=[
            {
                "ioc_type": "websocket_url",
                "value": "wss://c2.invalid/ws",
                "source_artifact": "assets/config.json",
                "extraction_method": "decoded_base64",
                "resource_key": "ws_endpoint",
            }
        ],
        tool_call_ids=["tc_1"],
    )
    assert model.websocket_urls == ["wss://c2.invalid/ws"]
    assert model.ioc_provenance[0]["source_artifact"] == "assets/config.json"
    assert model.ioc_provenance[0]["extraction_method"] == "decoded_base64"


def test_upload_rejects_spoofed_magic_bytes(tmp_path: Path) -> None:
    cfg = Settings(
        _env_file=None,  # type: ignore[call-arg]
        execution_mode="demo",
        auth_mode="optional",
        llm_provider="mock_deterministic",
        storage_root=tmp_path / "storage",
    )
    app = create_app(cfg)
    with TestClient(app) as client:
        for fname, mime, payload in (
            ("fake.apk", "application/vnd.android.package-archive", b"not a zip at all"),
            ("fake.pdf", "application/pdf", b"plain text renamed to pdf"),
            ("fake.png", "image/png", b"GIF89a not a png"),
            ("fake.jpg", "image/jpeg", b"not a jpeg"),
            ("fake.webp", "image/webp", b"RIFF1234NOTW"),
        ):
            resp = client.post(
                "/api/v1/cases/upload",
                files={"file": (fname, payload, mime)},
                data={"title": "Spoof test", "auto_run": "false"},
            )
            assert resp.status_code == 400, f"{fname} returned {resp.status_code}: {resp.text}"
            assert resp.json().get("error_code") == "INVALID_FILE_MAGIC"
