"""Unit tests for deterministic APK packer/entropy detection and Frida unpacker Protocol stub."""

from __future__ import annotations

import os

from mcp_servers.mcp_apk_re.packer_detector import FridaUnpackerStub, detect_packer


def test_detect_packer_flags_commercial_signatures_and_high_entropy_dex() -> None:
    high_ent_blob = os.urandom(4096)
    res = detect_packer(
        entry_names=["AndroidManifest.xml", "lib/arm64-v8a/libjiagu.so", "classes.dex"],
        dex_blobs=[("classes.dex", high_ent_blob)],
        asset_blobs=[("assets/payload.bin", os.urandom(2048))],
    )
    assert res.packer_detected is True
    assert res.packer_family == "Jiagu/360"
    assert res.max_dex_entropy >= 7.4
    assert len(res.high_entropy_assets) == 1
    assert res.frida_stub_status == "stub_unavailable"


def test_detect_packer_clean_low_entropy_apk() -> None:
    plain_dex = b"dex\n035\x00" + (b"hello_world_code" * 200)
    res = detect_packer(
        entry_names=["AndroidManifest.xml", "classes.dex"],
        dex_blobs=[("classes.dex", plain_dex)],
    )
    assert res.packer_detected is False
    assert res.packer_family is None
    assert res.max_dex_entropy < 7.4


def test_frida_unpacker_stub_honest_unconfigured_response() -> None:
    stub = FridaUnpackerStub("")
    out = stub.apk_dynamic_frida_unpack("/tmp/sample.apk")
    assert out["status"] == "stub_unavailable"
    assert out["dumped_dex_count"] == 0
