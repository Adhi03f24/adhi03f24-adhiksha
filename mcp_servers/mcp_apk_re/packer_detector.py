"""Deterministic Android APK packer/obfuscation detector and Frida dynamic-unpacker Protocol stub."""

from __future__ import annotations

import math
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Protocol

HIGH_ENTROPY_DEX_THRESHOLD = 7.4
HIGH_ENTROPY_ASSET_THRESHOLD = 7.6
MIN_ENTROPY_SAMPLE_BYTES = 1024
TINY_STUB_DEX_MAX_BYTES = 120 * 1024  # Typical loader stub classes.dex size (<120 KB)

# Benign compressed media, font, and text extensions that naturally have high entropy.
_BENIGN_ASSET_EXTS = (
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".bmp",
    ".ico",
    ".mp3",
    ".ogg",
    ".m4a",
    ".wav",
    ".mp4",
    ".webm",
    ".mkv",
    ".ttf",
    ".otf",
    ".woff",
    ".woff2",
    ".json",
    ".html",
    ".htm",
    ".css",
    ".txt",
    ".xml",
    ".properties",
    ".prof",
    ".profm",
    ".tflite",
    ".onnx",
    ".jsbundle",
)
_BENIGN_ASSET_MARKERS = (
    "index.android.bundle",
    "flutter_assets/",
    "dexopt/",
    "webkit/",
)
_LEGIT_RUNTIME_MARKERS = (
    "index.android.bundle",
    "libhermes.so",
    "libreactnative.so",
    "libflutter.so",
    "libapp.so",
)

# Known commercial & criminal-kit Android packer path/library/text signatures.
_PACKER_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("libjiagu", "Jiagu/360"),
    ("qihoo", "Jiagu/360"),
    ("libsecneo", "SecNeo/Bangcle"),
    ("libsecexe", "SecNeo/Bangcle"),
    ("secneo", "SecNeo/Bangcle"),
    ("bangcle", "SecNeo/Bangcle"),
    ("dexguard", "DexGuard"),
    ("libexecmain", "Ijiami"),
    ("libexec.so", "Ijiami"),
    ("ijiami", "Ijiami"),
    ("libshella", "Tencent Legu"),
    ("libshellx", "Tencent Legu"),
    ("tencent.stubshell", "Tencent Legu"),
    ("libbaiduprotect", "Baidu Protect"),
    ("baiduprotect", "Baidu Protect"),
    ("libprotectclass", "Encrypted Asset Loader"),
    ("libmobisec", "AliProtect/Mobisec"),
    ("libnesec", "NetEase Yidun"),
    ("libtup.so", "Tencent Legu"),
)


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits/byte (0.0 .. 8.0)."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return entropy


@dataclass
class PackerAssessment:
    """Deterministic packer/obfuscation evaluation for an APK archive."""

    packer_detected: bool
    packer_family: str | None
    max_dex_entropy: float
    high_entropy_assets: list[str] = field(default_factory=list)
    matched_signatures: list[str] = field(default_factory=list)
    frida_stub_status: str = "stub_unavailable"

    def to_dict(self) -> dict[str, Any]:
        return {
            "packer_detected": self.packer_detected,
            "packer_family": self.packer_family,
            "max_dex_entropy": round(self.max_dex_entropy, 3),
            "high_entropy_assets": self.high_entropy_assets,
            "matched_signatures": self.matched_signatures,
            "frida_stub_status": self.frida_stub_status,
        }


def detect_packer(
    *,
    entry_names: list[str],
    dex_blobs: list[tuple[str, bytes]],
    asset_blobs: list[tuple[str, bytes]] | None = None,
    frida_mcp_url: str = "",
) -> PackerAssessment:
    """Evaluate DEX entropy, encrypted asset payloads, and commercial packer signatures."""
    matched: list[str] = []
    seen: set[str] = set()
    primary_family: str | None = None

    def _record(family: str, evidence: str) -> None:
        nonlocal primary_family
        if primary_family is None:
            primary_family = family
        tag = f"{family}:{evidence}"
        if tag not in seen:
            seen.add(tag)
            matched.append(tag)

    for entry in entry_names:
        lower = entry.lower()
        for needle, family in _PACKER_SIGNATURES:
            if needle in lower:
                _record(family, entry)

    max_dex_entropy = 0.0
    for name, blob in dex_blobs:
        if len(blob) >= MIN_ENTROPY_SAMPLE_BYTES:
            ent = shannon_entropy(blob)
            max_dex_entropy = max(max_dex_entropy, ent)
            if ent >= HIGH_ENTROPY_DEX_THRESHOLD:
                _record("Encrypted/Packed DEX", f"{name} (H={ent:.2f})")

    has_legit_runtime = any(
        marker in entry.lower()
        for entry in entry_names
        for marker in _LEGIT_RUNTIME_MARKERS
    )
    has_tiny_stub_dex = any(
        name.lower() == "classes.dex" and 0 < len(blob) < TINY_STUB_DEX_MAX_BYTES
        for name, blob in dex_blobs
    )

    high_entropy_assets: list[str] = []
    for name, blob in asset_blobs or []:
        lower_name = name.lower()
        if lower_name.endswith(_BENIGN_ASSET_EXTS) or any(
            marker in lower_name for marker in _BENIGN_ASSET_MARKERS
        ):
            continue
        if len(blob) >= MIN_ENTROPY_SAMPLE_BYTES:
            ent = shannon_entropy(blob)
            if ent >= HIGH_ENTROPY_ASSET_THRESHOLD:
                high_entropy_assets.append(f"{name} (H={ent:.2f})")
                # Avoid false positives on legitimate React Native/Flutter bundles:
                # only flag Encrypted Asset Loader when paired with a tiny stub DEX
                # (or when no legitimate cross-platform runtime is present AND no other
                # dex exceeds normal app size).
                if has_tiny_stub_dex or (not has_legit_runtime and len(dex_blobs) <= 1):
                    _record("Encrypted Asset Loader", f"{name} (H={ent:.2f})")

    frida_status = "configured" if frida_mcp_url.strip() else "stub_unavailable"
    return PackerAssessment(
        packer_detected=bool(matched),
        packer_family=primary_family,
        max_dex_entropy=max_dex_entropy,
        high_entropy_assets=high_entropy_assets,
        matched_signatures=matched,
        frida_stub_status=frida_status,
    )


class DynamicUnpackerAdapter(Protocol):
    """Plug-in Protocol for labs with an isolated Android emulator + Frida DEX-dumper VM."""

    def apk_dynamic_frida_unpack(self, artifact_path: str, timeout_s: int = 120) -> dict[str, Any]: ...


class FridaUnpackerStub:
    """Honest fail-closed stub returned when no live FRIDA_MCP_URL sandbox VM is configured."""

    def __init__(self, endpoint_url: str = "") -> None:
        self.endpoint_url = endpoint_url.strip()

    def apk_dynamic_frida_unpack(self, artifact_path: str, timeout_s: int = 120) -> dict[str, Any]:
        del artifact_path, timeout_s
        if not self.endpoint_url:
            return {
                "status": "stub_unavailable",
                "dumped_dex_count": 0,
                "message": (
                    "No isolated Android/Frida dynamic-unpacking VM configured "
                    "(set FRIDA_MCP_URL to enable runtime DEX dumping)."
                ),
            }
        return {
            "status": "stub_configured_not_invoked",
            "endpoint_configured": True,
            "dumped_dex_count": 0,
            "message": "Frida MCP endpoint is configured; dynamic detonation requires separate isolated Android VM orchestration.",
        }
