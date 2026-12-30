"""Unit tests for zero-egress static APK C2/IOC extraction & provenance."""

from __future__ import annotations

import base64
import sys
import types
import zipfile
from pathlib import Path
from typing import Any

from mcp_servers.mcp_apk_re.static_c2_extractor import (
    TaggedString,
    deobfuscate_tagged_strings,
    extract_resources_arsc_strings,
    extract_static_c2_from_tagged_strings,
    is_benign_boilerplate_url,
    run_enhanced_static_c2_scan,
)

from adhiksha.schemas.enums import ExecutionMode


def _make_apk(path: Path, entries: dict[str, bytes]) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"<manifest package='com.scam.test'/>")
        for name, content in entries.items():
            zf.writestr(name, content)
    return path


def test_base64_and_hex_deobfuscation_provenance() -> None:
    b64_url = base64.b64encode(b"https://c2-panel.invalid/api/v1/drop").decode("ascii")
    hex_url = b"wss://relay-node.invalid:8443/stream".hex()

    pool = [
        TaggedString(text=b64_url, source_artifact="classes.dex", extraction_method="dex_strings"),
        TaggedString(text=hex_url, source_artifact="assets/loader.js", extraction_method="asset_scan"),
    ]
    decoded, checked = deobfuscate_tagged_strings(pool)
    assert checked >= 2
    by_method = {d.extraction_method: d for d in decoded}
    assert "decoded_base64" in by_method
    assert "decoded_hex" in by_method
    assert by_method["decoded_base64"].source_artifact == "classes.dex"
    assert by_method["decoded_hex"].source_artifact == "assets/loader.js"

    out = extract_static_c2_from_tagged_strings(decoded, execution_mode=ExecutionMode.LIVE)
    assert "https://c2-panel.invalid/api/v1/drop" in out["hardcoded_urls"]
    assert "wss://relay-node.invalid:8443/stream" in out["websocket_urls"]
    methods = {(h["value"], h["extraction_method"], h["source_artifact"]) for h in out["ioc_provenance"]}
    assert ("https://c2-panel.invalid/api/v1/drop", "decoded_base64", "classes.dex") in methods
    assert ("wss://relay-node.invalid:8443/stream", "decoded_hex", "assets/loader.js") in methods


def test_resources_arsc_extraction_with_keys(monkeypatch: Any, tmp_path: Path) -> None:
    fake_xml = (
        b"<resources>"
        b'<string name="firebase_database_url">https://scam-rtdb-test.firebaseio.com</string>'
        b'<string name="tg_bot_tok">bot123456789:AAFakeTestTokenForUnitTestingOnly12345</string>'
        b'<string name="sms_fwd">+919876543210</string>'
        b"</resources>"
    )

    class _FakeARSC:
        def get_strings_resources(self) -> bytes:
            return fake_xml

        def get_resolved_strings(self) -> dict[str, Any]:
            return {}

    class _FakeAPK:
        def __init__(self, _path: str) -> None:
            pass

        def get_android_resources(self) -> _FakeARSC:
            return _FakeARSC()

    mod = types.ModuleType("androguard.core.apk")
    mod.APK = _FakeAPK  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "androguard", types.ModuleType("androguard"))
    monkeypatch.setitem(sys.modules, "androguard.core", types.ModuleType("androguard.core"))
    monkeypatch.setitem(sys.modules, "androguard.core.apk", mod)

    apk = _make_apk(tmp_path / "arsc.apk", {})
    items, warnings = extract_resources_arsc_strings(apk)
    assert warnings == []
    keys = {i.resource_key: i.text for i in items}
    assert keys["firebase_database_url"] == "https://scam-rtdb-test.firebaseio.com"
    assert all(i.source_artifact == "resources.arsc" for i in items)

    out = extract_static_c2_from_tagged_strings(items, execution_mode=ExecutionMode.LIVE)
    assert "https://scam-rtdb-test.firebaseio.com" in out["firebase_urls"]
    assert len(out["telegram_bots"]) == 1
    assert "+919876543210" in out["phone_numbers"]
    assert any(
        h.get("resource_key") == "firebase_database_url" and h["source_artifact"] == "resources.arsc"
        for h in out["ioc_provenance"]
    )


def test_assets_and_native_so_and_boilerplate_filter(tmp_path: Path) -> None:
    fake_so = (
        b"\x7fELF\x00\x00\x00junkhttps://flutter-c2.invalid/beacon\x00"
        b"ws://schemas.android.com/apk/res/android\x00"
        b"http://www.w3.org/2001/XMLSchema\x00"
        b"http://127.0.0.1:8080/local\x00"
        b"http://localhost/dev\x00"
    )
    noisy_so = b"\x7fELF\x00https://should-skip-runtime.invalid/x\x00"
    config_json = (
        b'{"fb":"https://asset-kit.firebasedatabase.app",'
        b'"tg":"bot987654321:BBFakeAssetTokenForUnitTestingOnly67890",'
        b'"chat_id":"-1001234567890",'
        b'"upi":"scam.collect@okaxis"}'
    )
    apk = _make_apk(
        tmp_path / "full.apk",
        {
            "assets/config.json": config_json,
            "lib/arm64-v8a/libapp.so": fake_so,
            "lib/arm64-v8a/libflutter.so": noisy_so,
        },
    )

    out, warnings = run_enhanced_static_c2_scan(apk, execution_mode=ExecutionMode.LIVE)
    assert isinstance(warnings, list)
    assert "https://asset-kit.firebasedatabase.app" in out["firebase_urls"]
    assert "scam.collect@okaxis" in out["upi_ids"]
    assert "-1001234567890" in out["telegram_chat_ids"]
    assert len(out["telegram_bots"]) == 1
    assert "https://flutter-c2.invalid/beacon" in out["hardcoded_urls"]
    # Skipped noisy engine library
    assert "https://should-skip-runtime.invalid/x" not in out["hardcoded_urls"]
    # Filtered benign boilerplate URLs
    assert all("schemas.android.com" not in u for u in out["hardcoded_urls"])
    assert all("w3.org" not in u for u in out["hardcoded_urls"])
    assert all("127.0.0.1" not in u for u in out["hardcoded_urls"])
    assert all("localhost" not in u for u in out["hardcoded_urls"])
    assert out["static_c2_stats"]["asset_files_scanned"] == 1
    assert out["static_c2_stats"]["so_files_scanned"] == 1  # libapp.so scanned, libflutter.so skipped

    # Confirm explicit boilerplate helper
    assert is_benign_boilerplate_url("http://schemas.android.com/apk/res/android") is True
    assert is_benign_boilerplate_url("https://www.w3.org/1999/xhtml") is True
    assert is_benign_boilerplate_url("http://localhost:3000") is True
    assert is_benign_boilerplate_url("https://evil-c2.invalid/panel") is False
