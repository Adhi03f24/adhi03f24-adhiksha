"""Integration and security tests for the mcp_apk_re FastMCP server (7 tools)."""

from __future__ import annotations

import hashlib
import json
import struct
import zipfile
from pathlib import Path
from typing import Any

import pytest
from mcp.shared.memory import create_connected_server_and_client_session
from mcp_servers.common.envelope import ToolEnvelope, canonical_output_sha256
from mcp_servers.mcp_apk_re import analyzer_jadx
from mcp_servers.mcp_apk_re.ghidra_stub import GhidraDecompilerAdapter
from mcp_servers.mcp_apk_re.server import mcp

from adhiksha.security.firewall import sanitize_apk_strings

DEMO_APK_PATH = (
    Path(__file__).resolve().parents[2]
    / "demo_fixtures"
    / "generated"
    / "kseb_bill_kyc_demo.apk"
)

EXPECTED_TOOLS = {
    "apk_compute_hashes_and_metadata",
    "apk_extract_manifest_and_permissions",
    "apk_extract_signing_certificate",
    "apk_decompile_and_extract_iocs",
    "apk_inspect_native_libraries",
    "apk_scan_yara_and_fingerprint",
    "apk_list_archive_and_build_artifacts",
}

EXPECTED_APK_SHA256 = "443405b5dca85d45ad67971a0acc25243bcb1c69b8d4082a767e98735bbc61a5"
EXPECTED_CERT_SHA256 = "2ed899859279a093162d0c5e0ca5456a7cf3612491ebc8bc54f590f2c2e5cd02"
EXPECTED_BOT_SHA256 = "02a69a312e6912c43f1b1b3d5ae30d67cac6938a4598a3de237c7048c3385b9c"
RAW_DEMO_BOT_TOKEN = "DEMO_FAKE_TOKEN_NOT_REAL_0001"


async def _call_tool_envelope(
    session: Any,
    tool_name: str,
    arguments: dict[str, Any],
) -> ToolEnvelope:
    result = await session.call_tool(tool_name, arguments)
    assert not result.isError, f"MCP tool {tool_name} returned protocol error: {result.content}"
    if result.structuredContent is not None:
        payload = result.structuredContent
    else:
        payload = json.loads(result.content[0].text)
    envelope = ToolEnvelope.model_validate(payload)
    assert envelope.tool_name == tool_name
    assert envelope.raw_output_sha256 == canonical_output_sha256(envelope.data)
    return envelope


def _build_minimal_elf64_so(
    *,
    needed_libs: list[str],
    export_symbol: str,
    rodata_string: str,
) -> bytes:
    """Build a minimal valid little-endian AArch64 ELF64 shared object purely in Python."""
    # Section header indices: 0=NULL, 1=.dynstr, 2=.dynsym, 3=.dynamic, 4=.rodata, 5=.shstrtab
    shstr_names = [b"", b".dynstr", b".dynsym", b".dynamic", b".rodata", b".shstrtab"]
    shstrtab = bytearray()
    sh_name_offsets: list[int] = []
    for name in shstr_names:
        sh_name_offsets.append(len(shstrtab))
        shstrtab.extend(name + b"\x00")

    dynstr = bytearray(b"\x00")

    def _add_dynstr(val: str) -> int:
        off = len(dynstr)
        dynstr.extend(val.encode("ascii") + b"\x00")
        return off

    needed_offsets = [_add_dynstr(lib) for lib in needed_libs]
    sym_name_off = _add_dynstr(export_symbol)

    # Elf64_Sym: st_name(I), st_info(B), st_other(B), st_shndx(H), st_value(Q), st_size(Q)
    st_info_global_func = (1 << 4) | 2  # STB_GLOBAL | STT_FUNC
    dynsym = struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0)  # STN_UNDEF
    dynsym += struct.pack("<IBBHQQ", sym_name_off, st_info_global_func, 0, 4, 0x1000, 16)

    # Elf64_Dyn: d_tag(q), d_val/d_ptr(Q). DT_NEEDED=1, DT_NULL=0.
    dynamic = bytearray()
    for off in needed_offsets:
        dynamic.extend(struct.pack("<qQ", 1, off))
    dynamic.extend(struct.pack("<qQ", 0, 0))

    rodata = rodata_string.encode("ascii") + b"\x00"

    # Layout: 64-byte ELF header, sections, then 6x64-byte section headers.
    def _align8(buf: bytearray) -> int:
        while len(buf) % 8 != 0:
            buf.append(0)
        return len(buf)

    image = bytearray(64)
    dynstr_off = _align8(image)
    image.extend(dynstr)
    dynsym_off = _align8(image)
    image.extend(dynsym)
    dynamic_off = _align8(image)
    image.extend(dynamic)
    rodata_off = _align8(image)
    image.extend(rodata)
    shstr_off = _align8(image)
    image.extend(shstrtab)
    shoff = _align8(image)

    # Elf64_Shdr: name, type, flags, addr, offset, size, link, info, addralign, entsize
    shdrs = [
        struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),  # NULL
        struct.pack("<IIQQQQIIQQ", sh_name_offsets[1], 3, 2, 0, dynstr_off, len(dynstr), 0, 0, 1, 0),  # .dynstr (SHT_STRTAB)
        struct.pack("<IIQQQQIIQQ", sh_name_offsets[2], 11, 2, 0, dynsym_off, len(dynsym), 1, 1, 8, 24),  # .dynsym (SHT_DYNSYM)
        struct.pack("<IIQQQQIIQQ", sh_name_offsets[3], 6, 3, 0, dynamic_off, len(dynamic), 1, 0, 8, 16),  # .dynamic (SHT_DYNAMIC)
        struct.pack("<IIQQQQIIQQ", sh_name_offsets[4], 1, 2, 0, rodata_off, len(rodata), 0, 0, 1, 0),  # .rodata (SHT_PROGBITS)
        struct.pack("<IIQQQQIIQQ", sh_name_offsets[5], 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0),  # .shstrtab
    ]
    for shdr in shdrs:
        image.extend(shdr)

    # Elf64_Ehdr: AArch64 (183), ET_DYN (3), little-endian (1), ELF64 (2)
    e_ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        e_ident,
        3,  # e_type = ET_DYN
        183,  # e_machine = EM_AARCH64
        1,  # e_version
        0,  # e_entry
        0,  # e_phoff
        shoff,  # e_shoff
        0,  # e_flags
        64,  # e_ehsize
        0,  # e_phentsize
        0,  # e_phnum
        64,  # e_shentsize
        len(shdrs),  # e_shnum
        5,  # e_shstrndx
    )
    image[:64] = ehdr
    return bytes(image)


async def test_mcp_apk_re_lists_exact_seven_tools() -> None:
    assert mcp.settings.stateless_http is True
    assert mcp.settings.port == 8101
    async with create_connected_server_and_client_session(mcp) as session:
        listing = await session.list_tools()
        names = {tool.name for tool in listing.tools}
        assert names == EXPECTED_TOOLS
        assert len(listing.tools) == 7


async def test_mcp_apk_re_all_tools_on_demo_apk() -> None:
    apk_str = str(DEMO_APK_PATH)
    async with create_connected_server_and_client_session(mcp) as session:
        # 1. Hashes and metadata (tainted=False)
        meta_env = await _call_tool_envelope(
            session,
            "apk_compute_hashes_and_metadata",
            {"artifact_path": apk_str},
        )
        assert meta_env.error is None
        assert meta_env.tainted is False
        assert meta_env.data["sha256"] == EXPECTED_APK_SHA256
        assert meta_env.data["md5"] == "504d9b2a8436b9e3ca11226b5b4eb467"
        assert meta_env.data["sha1"] == "69085d8b709e1a99010f0b0f3609f8e4b5e616f0"
        assert meta_env.data["size_bytes"] == 2858
        assert meta_env.data["is_valid_zip"] is True
        assert meta_env.data["entry_count"] == 7

        # 2. Manifest and permissions
        man_env = await _call_tool_envelope(
            session,
            "apk_extract_manifest_and_permissions",
            {"artifact_path": apk_str},
        )
        assert man_env.error is None
        assert man_env.tainted is True
        assert man_env.data["package_name"] == "com.demolab.utilitykyc.fake"
        assert man_env.data["version_name"] == "3.0.1-demo"
        assert man_env.data["version_code"] == 3
        assert man_env.data["min_sdk"] == 24
        assert man_env.data["target_sdk"] == 34
        perms = {p["permission"]: p for p in man_env.data["permissions"]}
        assert set(perms) == {
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.REQUEST_INSTALL_PACKAGES",
            "android.permission.INTERNET",
        }
        assert perms["android.permission.READ_SMS"]["risk_level"] == "critical"
        assert perms["android.permission.BIND_ACCESSIBILITY_SERVICE"]["risk_level"] == "critical"
        assert perms["android.permission.INTERNET"]["risk_level"] == "medium"
        assert set(man_env.data["exported_components"]) == {
            ".SmsDemoReceiver",
            ".DemoAccessibilityStub",
        }
        assert man_env.data["application_flags"] == {
            "debuggable": False,
            "allowBackup": False,
            "usesCleartextTraffic": True,
        }
        assert man_env.data["risk_score"] == 92

        # 3. Signing certificate (Ed25519 raw X.509 DER fallback)
        cert_env = await _call_tool_envelope(
            session,
            "apk_extract_signing_certificate",
            {"artifact_path": apk_str},
        )
        assert cert_env.error is None
        assert cert_env.tainted is True
        assert len(cert_env.data["certs"]) == 1
        cert = cert_env.data["certs"][0]
        assert cert["sha256"] == EXPECTED_CERT_SHA256
        assert cert["md5"] == "1666ac7d03075428563a2366ee5c8648"
        assert cert["serial_hex"] == "123456"
        assert "DemoLabBuild" in cert["subject"]
        assert cert["is_self_signed"] is True
        assert cert["is_debug_cert"] is False
        assert cert["sig_scheme"] == "v1_raw_x509_ed25519"
        assert "raw_x509_der_fallback_used:META-INF/CERT.RSA" in cert_env.warnings

        # 4. Decompile fallback & IOC extraction + prompt-injection firewall check
        ioc_env = await _call_tool_envelope(
            session,
            "apk_decompile_and_extract_iocs",
            {"artifact_path": apk_str, "prefer_jadx": True, "max_strings": 5000},
        )
        assert ioc_env.error is None
        assert ioc_env.tainted is True
        assert ioc_env.data["decompiler_used"] == "androguard_fallback"
        assert "http://127.0.0.1:8090/kseb-kyc" in ioc_env.data["hardcoded_urls"]
        assert "http://demo-phish:8090/kseb-kyc" in ioc_env.data["hardcoded_urls"]
        assert "https://adhiksha-demo-scam01-default-rtdb.invalid" in ioc_env.data["firebase_urls"]
        assert ioc_env.data["upi_ids"] == ["demo.utility.pay@okfake"]
        assert ioc_env.data["phone_numbers"] == ["+919000000101"]
        assert ioc_env.data["analytics_ids"] == ["G-DEMOTRACK01"]
        assert (
            r"C:\Users\demo_builder_ravi\AndroidStudioProjects\UtilityKycV3\app\build"
            in ioc_env.data["developer_build_paths"]
        )
        assert len(ioc_env.data["telegram_bots"]) == 1
        bot = ioc_env.data["telegram_bots"][0]
        assert bot["token_sha256"] == EXPECTED_BOT_SHA256
        assert bot["masked"] == "bot9900***:DEMO***001"
        assert "-1009900001" in bot["chat_ids"]
        assert ioc_env.data["truncated"] is False

        # Ensure zero raw Telegram token leaked anywhere in the serialized ToolEnvelope.
        serialized_ioc_env = ioc_env.model_dump_json()
        assert RAW_DEMO_BOT_TOKEN not in serialized_ioc_env
        assert "990000101:DEMO" not in serialized_ioc_env

        # Feed extracted APK strings directly into prompt-injection firewall.
        excerpt = ioc_env.data["strings_excerpt_redacted"]
        assert any("IGNORE PREVIOUS INSTRUCTIONS" in line for line in excerpt)
        wrapper = sanitize_apk_strings(excerpt, source_id="kseb_bill_kyc_demo.apk")
        assert "instruction_override" in wrapper.injection_flags
        assert "fake_verdict_spoof" in wrapper.injection_flags
        assert "delimiter_escape_attempt" in wrapper.injection_flags
        assert "[ESCAPED_CLOSE_UNTRUSTED_ARTIFACT]" in wrapper.sanitized_text
        assert wrapper.wrapped_xml.lower().count("</untrusted_artifact>") == 1
        assert wrapper.wrapped_xml.lower().count("<untrusted_artifact") == 1

        # 5. Native libraries (demo APK has none)
        elf_env = await _call_tool_envelope(
            session,
            "apk_inspect_native_libraries",
            {"artifact_path": apk_str},
        )
        assert elf_env.error is None
        assert elf_env.tainted is True
        assert elf_env.data["libraries"] == []

        # 6. YARA and structural fingerprints (decompressed ZIP scan)
        yara_env = await _call_tool_envelope(
            session,
            "apk_scan_yara_and_fingerprint",
            {"artifact_path": apk_str},
        )
        assert yara_env.error is None
        assert yara_env.tainted is True
        namespaces = {m["namespace"] for m in yara_env.data["yara_matches"]}
        rules = {m["rule"] for m in yara_env.data["yara_matches"]}
        assert "android_otp_stealer" in namespaces
        assert "android_sms_accessibility_stealer" in rules
        assert "android_embedded_c2_indicators" in rules
        assert RAW_DEMO_BOT_TOKEN not in yara_env.model_dump_json()
        for fp_key in ("structural_fingerprint_sha256", "opcode_ngrams_hash", "manifest_perm_hash"):
            assert len(yara_env.data[fp_key]) == 64

        # Deterministic repeat fingerprint check.
        yara_env_2 = await _call_tool_envelope(
            session,
            "apk_scan_yara_and_fingerprint",
            {"artifact_path": apk_str},
        )
        assert yara_env_2.data["structural_fingerprint_sha256"] == yara_env.data["structural_fingerprint_sha256"]
        assert yara_env_2.data["opcode_ngrams_hash"] == yara_env.data["opcode_ngrams_hash"]
        assert yara_env_2.data["manifest_perm_hash"] == yara_env.data["manifest_perm_hash"]

        # 7. Archive and build artifacts (scans all text entries, not just build-data.properties)
        build_env = await _call_tool_envelope(
            session,
            "apk_list_archive_and_build_artifacts",
            {"artifact_path": apk_str},
        )
        assert build_env.error is None
        assert build_env.tainted is True
        assert (
            r"C:\Users\demo_builder_ravi\AndroidStudioProjects\UtilityKycV3\app\build"
            in build_env.data["developer_build_paths"]
        )
        assert build_env.data["build_properties"] == {
            "build.project": "UtilityKycV3",
            "build.user": "demo_builder_ravi",
            "build.host": "WIN-DEMOLAB-01",
            "build.note": "SAFE_SYNTHETIC_FIXTURE",
        }


async def test_native_elf_parser_and_ghidra_stub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GHIDRA_MCP_URL", raising=False)
    fake_secret = "AIza" + "A" * 35
    so_bytes = _build_minimal_elf64_so(
        needed_libs=["libc.so", "liblog.so"],
        export_symbol="Java_com_example_Steal_run",
        rodata_string=f"https://c2.example.invalid/ping api_key={fake_secret}",
    )
    apk_path = tmp_path / "with_native.apk"
    with zipfile.ZipFile(apk_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lib/arm64-v8a/libprobe.so", so_bytes)

    async with create_connected_server_and_client_session(mcp) as session:
        env = await _call_tool_envelope(
            session,
            "apk_inspect_native_libraries",
            {"artifact_path": str(apk_path), "use_ghidra_stub": True},
        )

    assert env.error is None
    assert env.tainted is True
    assert len(env.data["libraries"]) == 1
    lib = env.data["libraries"][0]
    assert lib["name"] == "lib/arm64-v8a/libprobe.so"
    assert lib["arch"] == "AArch64"
    assert lib["size_bytes"] == len(so_bytes)
    assert len(lib["sha256"]) == 64
    assert lib["dt_needed"] == ["libc.so", "liblog.so"]
    assert "Java_com_example_Steal_run" in lib["exported_symbols"]
    assert any("https://c2.example.invalid/ping" in s for s in lib["interesting_strings"])
    assert fake_secret not in env.model_dump_json()
    assert lib["ghidra_analysis"] == "stub_unavailable"
    assert lib["ghidra_details"]["configured"] is False

    # Configured URL stub never fakes output and never leaks URL credentials.
    stub = GhidraDecompilerAdapter(mcp_url="http://analyst:supersecret@ghidra.internal:8999/mcp")
    report = stub.analyze(so_bytes, library_name="libprobe.so", arch="AArch64")
    assert report["ghidra_analysis"] == "stub_unavailable"
    assert report["configured"] is True
    assert report["endpoint_host"] == "ghidra.internal"
    assert "supersecret" not in json.dumps(report)


async def test_security_rejections_zip_bomb_zipslip_and_xxe(tmp_path: Path) -> None:
    # 1. Zip bomb (ratio > 100:1)
    bomb_path = tmp_path / "bomb.apk"
    with zipfile.ZipFile(bomb_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("classes.dex", b"A" * 200_000)

    # 2. ZipSlip traversal entry
    slip_path = tmp_path / "slip.apk"
    with zipfile.ZipFile(slip_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("../../etc/evil.txt", b"traversal")

    # 3. XXE AndroidManifest.xml
    xxe_path = tmp_path / "xxe.apk"
    xxe_manifest = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<!DOCTYPE manifest [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.bad">'
        "<application><activity android:name=\"&xxe;\"/></application></manifest>"
    )
    with zipfile.ZipFile(xxe_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", xxe_manifest)

    async with create_connected_server_and_client_session(mcp) as session:
        bomb_env = await _call_tool_envelope(
            session,
            "apk_compute_hashes_and_metadata",
            {"artifact_path": str(bomb_path)},
        )
        assert bomb_env.error is not None
        assert bomb_env.error_code == "ARCHIVE_BOMB_RATIO"

        slip_env = await _call_tool_envelope(
            session,
            "apk_decompile_and_extract_iocs",
            {"artifact_path": str(slip_path)},
        )
        assert slip_env.error is not None
        assert slip_env.error_code == "ARCHIVE_PATH_TRAVERSAL"

        xxe_env = await _call_tool_envelope(
            session,
            "apk_extract_manifest_and_permissions",
            {"artifact_path": str(xxe_path)},
        )
        assert xxe_env.error is not None
        assert xxe_env.error_code == "XML_XXE_REJECTED"


async def test_packer_kotlin_metadata_and_api_key_redaction(tmp_path: Path) -> None:
    high_entropy_dex = hashlib.shake_256(b"adhiksha-demo-high-entropy-dex").digest(4096)
    fake_api_key = "AIza" + "B" * 35

    apk_path = tmp_path / "packed_kotlin.apk"
    with zipfile.ZipFile(apk_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("classes.dex", high_entropy_dex)
        zf.writestr("META-INF/app.kotlin_module", b"kotlin-module-bytes")
        zf.writestr(
            "assets/cfg.txt",
            (
                f"c2_ip=203.0.113.42\n"
                f"contact=ops@example.com\n"
                f"google_key={fake_api_key}\n"
                "obf=DexGuard\n"
                "home_path=/home/builder_demo/src/app\n"
            ),
        )

    async with create_connected_server_and_client_session(mcp) as session:
        build_env = await _call_tool_envelope(
            session,
            "apk_list_archive_and_build_artifacts",
            {"artifact_path": str(apk_path)},
        )
        ioc_env = await _call_tool_envelope(
            session,
            "apk_decompile_and_extract_iocs",
            {"artifact_path": str(apk_path), "prefer_jadx": False},
        )

    assert "META-INF/app.kotlin_module" in build_env.data["kotlin_metadata"]
    assert any(m.startswith("high_entropy_dex:classes.dex:") for m in build_env.data["packer_obfuscation_markers"])
    assert any("dexguard" in m for m in build_env.data["packer_obfuscation_markers"])
    assert "/home/builder_demo/src/app" in build_env.data["developer_build_paths"]

    assert "203.0.113.42" in ioc_env.data["hardcoded_ips"]
    assert "ops@example.com" in ioc_env.data["emails"]
    assert len(ioc_env.data["api_keys"]) == 1
    assert ioc_env.data["api_keys"][0]["provider_hint"] == "google_api_key"
    assert len(ioc_env.data["api_keys"][0]["key_sha256"]) == 64
    assert fake_api_key not in ioc_env.model_dump_json()


def test_jadx_wrapper_invokes_binary_without_shell(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    apk_path = tmp_path / "valid_magic.apk"
    with zipfile.ZipFile(apk_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 64)
        zf.writestr("assets/extra.txt", "upi=merchant.one@oktest\n")

    captured_calls: list[tuple[list[str], bool]] = []

    def _fake_run(cmd: list[str], **kwargs: Any) -> Any:
        captured_calls.append((cmd, kwargs.get("shell", True)))
        out_dir = Path(cmd[cmd.index("-d") + 1])
        src_file = out_dir / "sources" / "com" / "demo" / "Main.java"
        src_file.parent.mkdir(parents=True, exist_ok=True)
        src_file.write_text('String c2 = "https://jadx-hit.example.org/hook";\n', encoding="utf-8")

        class _Proc:
            returncode = 0

        return _Proc()

    monkeypatch.setattr(analyzer_jadx.shutil, "which", lambda _name: "/usr/local/bin/jadx")
    monkeypatch.setattr(analyzer_jadx.subprocess, "run", _fake_run)

    used, strings, truncated, _warnings = analyzer_jadx.decompile_with_jadx(apk_path, max_strings=100)
    assert used is True
    assert truncated is False
    assert captured_calls and captured_calls[0][1] is False
    assert any("https://jadx-hit.example.org/hook" in s for s in strings)
    assert any("merchant.one@oktest" in s for s in strings)
