"""FastMCP server (mcp_apk_re) exposing 7 static, zero-network APK analysis tools."""

from __future__ import annotations

import argparse
import hashlib
import math
import os
import re
import time
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import pkcs7
from mcp.server.fastmcp import FastMCP

from adhiksha.config import get_settings
from adhiksha.ledger.vault import compute_digests
from adhiksha.schemas.enums import ExecutionMode, IOCType, ProviderMode
from adhiksha.security.archive_guard import (
    DEFAULT_MAX_ARCHIVE_BYTES,
    DEFAULT_MAX_ENTRY_BYTES,
    ArchiveSecurityError,
    inspect_zip_archive,
    safe_read_zip_member,
)
from adhiksha.security.ioc_validator import validate_ioc
from mcp_servers.common.envelope import ToolEnvelope, build_envelope, error_envelope
from mcp_servers.common.yara_engine import compute_structural_fingerprint, scan_zip_entries
from mcp_servers.mcp_apk_re.analyzer_androguard import (
    extract_apk_certificates_with_androguard,
    extract_iocs_from_strings,
    has_valid_dalvik_dex_magic,
    parse_binary_axml_with_androguard,
    scan_archive_for_strings,
)
from mcp_servers.mcp_apk_re.analyzer_elf import inspect_native_libraries
from mcp_servers.mcp_apk_re.analyzer_jadx import decompile_with_jadx
from mcp_servers.mcp_apk_re.static_c2_extractor import run_enhanced_static_c2_scan

_ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
_FORBIDDEN_XML_DECL_RE = re.compile(r"(?i)<!\s*(?:doctype|entity|element|attlist)\b")
_DEV_BUILD_PATH_RE = re.compile(
    r"(?:[A-Za-z]:\\Users\\[^\s\"'<>|]{2,240}|/(?:Users|home)/[^\s\"'<>|]{2,240})"
)
_SIG_CERT_EXTS = (".rsa", ".dsa", ".ec")
_SKIP_TEXT_SCAN_EXTS = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".bmp",
        ".ico",
        ".so",
        ".rsa",
        ".dsa",
        ".ec",
        ".ogg",
        ".mp3",
        ".mp4",
        ".wav",
        ".ttf",
        ".otf",
        ".woff",
        ".woff2",
        ".arsc",
    }
)
_MAX_BUILD_ARTIFACT_ENTRY_BYTES = 10 * 1024 * 1024
_HIGH_ENTROPY_THRESHOLD = 7.4
_HIGH_ENTROPY_MIN_BYTES = 1024

_PERMISSION_RISK_CATALOG: dict[str, tuple[str, str, str]] = {
    "android.permission.READ_SMS": (
        "critical",
        "sms_otp",
        "Can read stored SMS messages including bank/service OTPs.",
    ),
    "android.permission.RECEIVE_SMS": (
        "critical",
        "sms_otp",
        "Can intercept incoming SMS messages and OTP codes in real time.",
    ),
    "android.permission.SEND_SMS": (
        "critical",
        "sms_fraud",
        "Can silently send SMS messages for propagation or SIM-binding abuse.",
    ),
    "android.permission.WRITE_SMS": (
        "critical",
        "sms_otp",
        "Can alter or hide SMS messages from the victim.",
    ),
    "android.permission.RECEIVE_WAP_PUSH": (
        "critical",
        "sms_otp",
        "Can intercept WAP push messages used for provisioning or alerts.",
    ),
    "android.permission.BIND_ACCESSIBILITY_SERVICE": (
        "critical",
        "accessibility_abuse",
        "Can observe screen contents and perform automated UI actions (overlay/OTP theft).",
    ),
    "android.permission.REQUEST_INSTALL_PACKAGES": (
        "critical",
        "dropper",
        "Can prompt installation of secondary malicious APK payloads.",
    ),
    "android.permission.SYSTEM_ALERT_WINDOW": (
        "critical",
        "overlay",
        "Can draw phishing overlays above legitimate banking or UPI apps.",
    ),
    "android.permission.BIND_DEVICE_ADMIN": (
        "critical",
        "persistence",
        "Can resist uninstallation and enforce device administration policies.",
    ),
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE": (
        "critical",
        "otp_capture",
        "Can read incoming notifications including OTPs and banking alerts.",
    ),
    "android.permission.READ_CALL_LOG": (
        "high",
        "spyware",
        "Can exfiltrate call history and verify social-engineering call attempts.",
    ),
    "android.permission.PROCESS_OUTGOING_CALLS": (
        "high",
        "call_forwarding",
        "Can monitor or redirect outgoing calls (USSD call-forwarding abuse).",
    ),
    "android.permission.CALL_PHONE": (
        "high",
        "call_forwarding",
        "Can initiate calls or USSD forwarding codes programmatically.",
    ),
    "android.permission.READ_CONTACTS": (
        "high",
        "recon",
        "Can harvest victim contacts for extortion or spam propagation.",
    ),
    "android.permission.READ_PHONE_STATE": (
        "high",
        "fingerprint",
        "Can read device/SIM identifiers and call state.",
    ),
    "android.permission.RECORD_AUDIO": (
        "high",
        "spyware",
        "Can record microphone audio.",
    ),
    "android.permission.CAMERA": (
        "high",
        "spyware",
        "Can capture images or video.",
    ),
    "android.permission.QUERY_ALL_PACKAGES": (
        "high",
        "recon",
        "Can enumerate installed banking and UPI apps.",
    ),
    "android.permission.READ_MEDIA_IMAGES": (
        "high",
        "exfil",
        "Can access photos and screenshots stored on the device.",
    ),
    "android.permission.INTERNET": (
        "medium",
        "network",
        "Allows network communication for C2 and data exfiltration.",
    ),
    "android.permission.ACCESS_FINE_LOCATION": (
        "medium",
        "location",
        "Can read precise GPS location.",
    ),
    "android.permission.ACCESS_COARSE_LOCATION": (
        "medium",
        "location",
        "Can read approximate location.",
    ),
    "android.permission.RECEIVE_BOOT_COMPLETED": (
        "medium",
        "persistence",
        "Allows automatic start after device reboot.",
    ),
    "android.permission.FOREGROUND_SERVICE": (
        "medium",
        "persistence",
        "Allows long-running background execution with minimal visibility.",
    ),
    "android.permission.POST_NOTIFICATIONS": (
        "medium",
        "social_engineering",
        "Allows posting deceptive notification alerts.",
    ),
    "android.permission.WRITE_EXTERNAL_STORAGE": (
        "medium",
        "storage",
        "Allows writing dropped payloads to shared storage.",
    ),
    "android.permission.READ_EXTERNAL_STORAGE": (
        "medium",
        "storage",
        "Allows reading files from shared storage.",
    ),
}

_RISK_WEIGHTS: dict[str, int] = {
    "critical": 15,
    "high": 10,
    "medium": 4,
    "low": 1,
}

_PACKER_PATH_MARKERS: tuple[tuple[str, str], ...] = (
    ("libjiagu", "qihoo_jiagu"),
    ("libsecshell", "bangcle_secshell"),
    ("libdexhelper", "bangcle_dexhelper"),
    ("libtup", "tencent_legu"),
    ("libnesec", "netease_yidun"),
    ("libexecmain", "ijiami"),
    ("dexprotector", "dexprotector"),
)

_PACKER_TEXT_MARKERS: tuple[tuple[str, str], ...] = (
    ("dexguard", "dexguard"),
    ("proguard", "proguard"),
    ("jiagu", "qihoo_jiagu"),
    ("allatori", "allatori"),
    ("bangcle", "bangcle"),
    ("ijiami", "ijiami"),
    ("secneo", "secneo"),
)


def _decode_xml_candidate(xml_bytes: bytes) -> str:
    if xml_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        return xml_bytes.decode("utf-16", errors="replace")
    if b"\x00" in xml_bytes[:64]:
        # Detect BOM-less UTF-16LE/BE XML declarations.
        if xml_bytes.startswith(b"<\x00"):
            return xml_bytes.decode("utf-16-le", errors="replace")
        if xml_bytes.startswith(b"\x00<"):
            return xml_bytes.decode("utf-16-be", errors="replace")
    return xml_bytes.decode("utf-8-sig", errors="replace")


def _looks_like_plain_xml(xml_bytes: bytes) -> bool:
    decoded = _decode_xml_candidate(xml_bytes).lstrip()
    lower = decoded.lower()
    return (
        lower.startswith("<?xml")
        or lower.startswith("<manifest")
        or lower.startswith("<!doctype")
        or lower.startswith("<!entity")
    )


def _safe_parse_xml(xml_bytes: bytes) -> ET.Element:
    decoded = _decode_xml_candidate(xml_bytes)
    if _FORBIDDEN_XML_DECL_RE.search(decoded):
        raise ValueError("XML_XXE_REJECTED: DTD/ENTITY declarations are forbidden")

    try:
        import defusedxml.ElementTree as defused_et  # type: ignore[import-untyped]

        return defused_et.fromstring(decoded)
    except ImportError:
        return ET.fromstring(decoded)  # noqa: S314


def _parse_int_attr(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value.strip())
    except ValueError:
        return None


def _parse_bool_attr(value: str | None, *, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() == "true"


def _classify_permission(permission: str) -> dict[str, str]:
    info = _PERMISSION_RISK_CATALOG.get(permission)
    if info is None:
        return {
            "permission": permission,
            "risk_level": "low",
            "category": "general",
            "rationale": "Standard or custom Android permission.",
        }
    risk_level, category, rationale = info
    return {
        "permission": permission,
        "risk_level": risk_level,
        "category": category,
        "rationale": rationale,
    }


def _compute_manifest_risk_score(
    *,
    permissions: list[dict[str, str]],
    exported_components: list[str],
    application_flags: dict[str, bool],
) -> int:
    score = sum(_RISK_WEIGHTS.get(item["risk_level"], 1) for item in permissions)
    perm_names = {item["permission"] for item in permissions}

    has_sms = bool(
        perm_names
        & {
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.SEND_SMS",
        }
    )
    if has_sms and "android.permission.BIND_ACCESSIBILITY_SERVICE" in perm_names:
        score += 12
    if application_flags.get("debuggable"):
        score += 10
    if application_flags.get("usesCleartextTraffic"):
        score += 10
    if application_flags.get("allowBackup"):
        score += 4
    score += min(15, len(exported_components) * 3)
    return max(0, min(100, score))


def _extract_manifest_fields(root: ET.Element) -> dict[str, Any]:
    package_name = str(root.attrib.get("package", "")).strip()
    version_name = root.attrib.get(f"{_ANDROID_NS}versionName")
    version_code = _parse_int_attr(root.attrib.get(f"{_ANDROID_NS}versionCode"))

    uses_sdk = root.find("uses-sdk")
    min_sdk = (
        _parse_int_attr(uses_sdk.attrib.get(f"{_ANDROID_NS}minSdkVersion"))
        if uses_sdk is not None
        else None
    )
    target_sdk = (
        _parse_int_attr(uses_sdk.attrib.get(f"{_ANDROID_NS}targetSdkVersion"))
        if uses_sdk is not None
        else None
    )

    permissions: list[dict[str, str]] = []
    seen_perms: set[str] = set()
    for tag in ("uses-permission", "uses-permission-sdk-23"):
        for elem in root.findall(tag):
            perm_name = str(elem.attrib.get(f"{_ANDROID_NS}name", "")).strip()
            if perm_name and perm_name not in seen_perms:
                seen_perms.add(perm_name)
                permissions.append(_classify_permission(perm_name))

    app_elem = root.find("application")
    application_flags = {
        "debuggable": False,
        "allowBackup": False,
        "usesCleartextTraffic": False,
    }
    exported_components: list[str] = []
    seen_components: set[str] = set()

    if app_elem is not None:
        application_flags = {
            "debuggable": _parse_bool_attr(
                app_elem.attrib.get(f"{_ANDROID_NS}debuggable"), default=False
            ),
            "allowBackup": _parse_bool_attr(
                app_elem.attrib.get(f"{_ANDROID_NS}allowBackup"), default=False
            ),
            "usesCleartextTraffic": _parse_bool_attr(
                app_elem.attrib.get(f"{_ANDROID_NS}usesCleartextTraffic"), default=False
            ),
        }
        for comp_tag in ("activity", "activity-alias", "service", "receiver", "provider"):
            for comp in app_elem.findall(comp_tag):
                comp_name = str(comp.attrib.get(f"{_ANDROID_NS}name", "")).strip()
                exported_attr = comp.attrib.get(f"{_ANDROID_NS}exported")
                if exported_attr is not None:
                    is_exported = exported_attr.strip().lower() == "true"
                else:
                    is_exported = comp.find("intent-filter") is not None
                if is_exported and comp_name and comp_name not in seen_components:
                    seen_components.add(comp_name)
                    exported_components.append(comp_name)

    risk_score = _compute_manifest_risk_score(
        permissions=permissions,
        exported_components=exported_components,
        application_flags=application_flags,
    )

    return {
        "package_name": package_name,
        "version_name": version_name,
        "version_code": version_code,
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
        "permissions": permissions,
        "exported_components": exported_components,
        "application_flags": application_flags,
        "risk_score": risk_score,
    }


def _parse_manifest_from_archive(archive_path: Path) -> tuple[dict[str, Any], list[str]]:
    inspection = inspect_zip_archive(archive_path)
    warnings: list[str] = list(inspection.warnings)
    if "AndroidManifest.xml" not in inspection.entry_names:
        raise FileNotFoundError("AndroidManifest.xml not found in archive")

    with zipfile.ZipFile(archive_path, mode="r") as zf:
        manifest_bytes = safe_read_zip_member(
            zf,
            "AndroidManifest.xml",
            max_entry_bytes=DEFAULT_MAX_ENTRY_BYTES,
        )

    if _looks_like_plain_xml(manifest_bytes):
        root = _safe_parse_xml(manifest_bytes)
        return _extract_manifest_fields(root), warnings

    decoded_axml = parse_binary_axml_with_androguard(manifest_bytes)
    if decoded_axml is None:
        raise RuntimeError(
            "AXML_PARSER_UNAVAILABLE: binary AndroidManifest.xml requires optional androguard package"
        )
    warnings.append("manifest_decoded_via_androguard_axml")
    root = _safe_parse_xml(decoded_axml)
    return _extract_manifest_fields(root), warnings


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return entropy


def _compute_opcode_ngrams_hash(archive_path: Path, entry_names: list[str]) -> str:
    tokens: list[str] = []
    dex_entries = sorted(
        name for name in entry_names if name.lower().startswith("classes") and name.lower().endswith(".dex")
    )
    with zipfile.ZipFile(archive_path, mode="r") as zf:
        if dex_entries:
            for name in dex_entries:
                dex_bytes = safe_read_zip_member(zf, name, max_entry_bytes=DEFAULT_MAX_ENTRY_BYTES)
                if has_valid_dalvik_dex_magic(dex_bytes):
                    sample = dex_bytes[:65_536]
                    for idx in range(0, max(0, len(sample) - 3), 4):
                        tokens.append(f"d4:{sample[idx : idx + 4].hex()}")
                        if len(tokens) >= 2000:
                            break
                else:
                    words = re.findall(r"[A-Za-z0-9_.:/@-]+", dex_bytes.decode("utf-8", errors="ignore"))
                    for idx in range(len(words)):
                        gram = " ".join(words[idx : idx + 3])
                        if gram:
                            tokens.append(f"t3:{gram}")
                        if len(tokens) >= 2000:
                            break
        else:
            for name in sorted(entry_names):
                tokens.append(f"entry:{name}")
    return compute_structural_fingerprint(tokens)


def _cert_to_dict(
    cert: x509.Certificate,
    *,
    loaded_via_pkcs7: bool,
    scheme_override: str | None = None,
) -> dict[str, Any]:
    cert_der = cert.public_bytes(serialization.Encoding.DER)
    sha256_hex = hashlib.sha256(cert_der).hexdigest()
    md5_hex = hashlib.md5(cert_der, usedforsecurity=False).hexdigest()
    issuer = cert.issuer.rfc4514_string()
    subject = cert.subject.rfc4514_string()
    pub_key = cert.public_key()
    sig_hash_alg = cert.signature_hash_algorithm  # None for Ed25519 / Ed448 (RFC 8032 / 8410).

    if scheme_override:
        sig_scheme = scheme_override
    elif loaded_via_pkcs7:
        sig_scheme = "v1_pkcs7"
    elif isinstance(pub_key, Ed25519PublicKey) or sig_hash_alg is None:
        sig_scheme = "v1_raw_x509_ed25519" if isinstance(pub_key, Ed25519PublicKey) else "v1_raw_x509_der"
    else:
        sig_scheme = "v1_raw_x509_der"

    return {
        "sha256": sha256_hex,
        "md5": md5_hex,
        "issuer": issuer,
        "subject": subject,
        "serial_hex": format(cert.serial_number, "x"),
        "valid_from": cert.not_valid_before_utc.isoformat(),
        "valid_to": cert.not_valid_after_utc.isoformat(),
        "sig_scheme": sig_scheme,
        "is_self_signed": cert.issuer == cert.subject,
        "is_debug_cert": "android debug" in subject.lower() or "android debug" in issuer.lower(),
    }


_ENFORCE_VAULT_CONTAINMENT = False


def _validate_artifact_path(artifact_path: str) -> Path:
    """Resolve artifact_path and enforce vault containment on HTTP MCP servers."""
    candidate = Path(artifact_path).resolve()
    if not _ENFORCE_VAULT_CONTAINMENT:
        return candidate
    settings = get_settings()
    allowed_roots = [settings.vault_dir.resolve()]
    mount_raw = settings.mcp_shared_vault_mount.strip()
    if mount_raw:
        allowed_roots.append(Path(mount_raw).resolve())
    for root in allowed_roots:
        try:
            candidate.relative_to(root)
            return candidate
        except ValueError:
            continue
    raise ValueError("ARTIFACT_PATH_FORBIDDEN: path is outside configured vault mount")


def _validate_rules_dir(rules_dir: str | None) -> Path | None:
    if rules_dir is None:
        return None
    candidate = Path(rules_dir).resolve()
    if not _ENFORCE_VAULT_CONTAINMENT:
        return candidate
    builtin_rules = (Path(__file__).resolve().parents[2] / "sandboxes" / "yara_rules").resolve()
    try:
        candidate.relative_to(builtin_rules)
        return candidate
    except ValueError:
        raise ValueError("RULES_DIR_FORBIDDEN: custom rules_dir outside built-in rules directory") from None


def _register_tools(server: FastMCP) -> None:
    @server.tool()
    def apk_compute_hashes_and_metadata(
        artifact_path: str,
        max_bytes: int = DEFAULT_MAX_ARCHIVE_BYTES,
    ) -> ToolEnvelope:
        """Compute cryptographic hashes and validated ZIP metadata for an APK artifact."""
        tool_name = "apk_compute_hashes_and_metadata"
        started = time.monotonic()
        try:
            path = _validate_artifact_path(artifact_path)
            inspection = inspect_zip_archive(path, max_archive_bytes=max_bytes)
        except (ArchiveSecurityError, ValueError) as exc:
            err_code = exc.error_code if isinstance(exc, ArchiveSecurityError) else "PATH_FORBIDDEN"
            msg = exc.detail if isinstance(exc, ArchiveSecurityError) else str(exc)
            return error_envelope(
                tool_name=tool_name,
                error_code=err_code,
                message=msg,
                provider_mode=ProviderMode.LIVE,
                started_at=started,
                tainted=False,
            )

        raw_bytes = path.read_bytes()
        sha256_hex, md5_hex, sha1_hex = compute_digests(raw_bytes)
        data: dict[str, Any] = {
            "sha256": sha256_hex,
            "md5": md5_hex,
            "sha1": sha1_hex,
            "size_bytes": inspection.size_bytes,
            "is_valid_zip": True,
            "entry_count": inspection.entry_count,
            "compression_ratio": inspection.compression_ratio,
            "archive_warnings": inspection.warnings,
        }
        return build_envelope(
            tool_name=tool_name,
            data=data,
            provider_mode=ProviderMode.LIVE,
            tainted=False,
            started_at=started,
            warnings=inspection.warnings,
        )

    @server.tool()
    def apk_extract_manifest_and_permissions(artifact_path: str) -> ToolEnvelope:
        """Parse AndroidManifest.xml (XXE-safe plain XML or optional AXML) and score permissions."""
        tool_name = "apk_extract_manifest_and_permissions"
        started = time.monotonic()
        try:
            path = _validate_artifact_path(artifact_path)
            manifest_data, warnings = _parse_manifest_from_archive(path)
        except ArchiveSecurityError as exc:
            return error_envelope(
                tool_name=tool_name,
                error_code=exc.error_code,
                message=exc.detail,
                provider_mode=ProviderMode.LIVE,
                started_at=started,
                tainted=True,
            )
        except FileNotFoundError as exc:
            return error_envelope(
                tool_name=tool_name,
                error_code="MANIFEST_MISSING",
                message=str(exc),
                provider_mode=ProviderMode.LIVE,
                started_at=started,
                tainted=True,
            )
        except ValueError as exc:
            msg = str(exc)
            code = "XML_XXE_REJECTED" if "XML_XXE_REJECTED" in msg else "MANIFEST_PARSE_ERROR"
            return error_envelope(
                tool_name=tool_name,
                error_code=code,
                message=msg,
                provider_mode=ProviderMode.LIVE,
                started_at=started,
                tainted=True,
            )
        except RuntimeError as exc:
            return error_envelope(
                tool_name=tool_name,
                error_code="AXML_PARSER_UNAVAILABLE",
                message=str(exc),
                provider_mode=ProviderMode.LIVE,
                started_at=started,
                tainted=True,
            )
        except ET.ParseError as exc:
            return error_envelope(
                tool_name=tool_name,
                error_code="MANIFEST_PARSE_ERROR",
                message=f"Malformed AndroidManifest.xml: {exc}",
                provider_mode=ProviderMode.LIVE,
                started_at=started,
                tainted=True,
            )

        return build_envelope(
            tool_name=tool_name,
            data=manifest_data,
            provider_mode=ProviderMode.LIVE,
            tainted=True,
            started_at=started,
            warnings=warnings,
        )

    @server.tool()
    def apk_extract_signing_certificate(artifact_path: str) -> ToolEnvelope:
        """Extract signing certificate metadata via PKCS#7 with raw X.509 DER fallback."""
        tool_name = "apk_extract_signing_certificate"
        started = time.monotonic()
        try:
            path = _validate_artifact_path(artifact_path)
            inspection = inspect_zip_archive(path)
        except (ArchiveSecurityError, ValueError) as exc:
            err_code = exc.error_code if isinstance(exc, ArchiveSecurityError) else "PATH_FORBIDDEN"
            msg = exc.detail if isinstance(exc, ArchiveSecurityError) else str(exc)
            return error_envelope(
                tool_name=tool_name,
                error_code=err_code,
                message=msg,
                provider_mode=ProviderMode.LIVE,
                started_at=started,
                tainted=True,
            )

        warnings: list[str] = list(inspection.warnings)
        certs: list[dict[str, Any]] = []
        seen_fps: set[str] = set()

        # 1. Primary path: APK Signature Scheme v3 -> v2 -> v1 DER extraction via androguard.
        ag_certs, ag_warnings = extract_apk_certificates_with_androguard(path)
        warnings.extend(ag_warnings)
        for der_blob, scheme in ag_certs:
            try:
                cert_obj = x509.load_der_x509_certificate(der_blob)
            except (ValueError, TypeError) as exc:
                warnings.append(f"androguard_cert_parse_failed:{scheme}:{exc}")
                continue
            cert_dict = _cert_to_dict(cert_obj, loaded_via_pkcs7=False, scheme_override=scheme)
            if cert_dict["sha256"] not in seen_fps:
                seen_fps.add(cert_dict["sha256"])
                certs.append(cert_dict)

        # 2. Fallback path: legacy v1 META-INF/*.RSA|*.DSA|*.EC (PKCS#7 or raw X.509 DER).
        if not certs:
            cert_entries = [
                name
                for name in inspection.entry_names
                if name.upper().startswith("META-INF/") and name.lower().endswith(_SIG_CERT_EXTS)
            ]
            with zipfile.ZipFile(path, mode="r") as zf:
                for entry_name in cert_entries:
                    try:
                        blob = safe_read_zip_member(
                            zf,
                            entry_name,
                            max_entry_bytes=DEFAULT_MAX_ENTRY_BYTES,
                        )
                    except ArchiveSecurityError as exc:
                        warnings.append(f"cert_entry_skipped:{entry_name}:{exc.error_code}")
                        continue

                    loaded_via_pkcs7 = True
                    parsed_certs: list[x509.Certificate] = []
                    try:
                        parsed_certs = list(pkcs7.load_der_pkcs7_certificates(blob))
                    except (ValueError, TypeError):
                        parsed_certs = []

                    if not parsed_certs:
                        loaded_via_pkcs7 = False
                        try:
                            parsed_certs = [x509.load_der_x509_certificate(blob)]
                            warnings.append(f"raw_x509_der_fallback_used:{entry_name}")
                        except (ValueError, TypeError) as exc:
                            warnings.append(f"cert_parse_failed:{entry_name}:{exc}")
                            continue

                    for cert in parsed_certs:
                        cert_dict = _cert_to_dict(cert, loaded_via_pkcs7=loaded_via_pkcs7)
                        if cert_dict["sha256"] not in seen_fps:
                            seen_fps.add(cert_dict["sha256"])
                            certs.append(cert_dict)

            if not cert_entries and not certs:
                warnings.append("no_v1_signing_certificate_entries_found")

        return build_envelope(
            tool_name=tool_name,
            data={"certs": certs},
            provider_mode=ProviderMode.LIVE,
            tainted=True,
            started_at=started,
            warnings=warnings,
        )

    @server.tool()
    def apk_decompile_and_extract_iocs(
        artifact_path: str,
        prefer_jadx: bool = True,
        max_strings: int = 5000,
    ) -> ToolEnvelope:
        """Decompile via bounded jadx (or fallback string extractor) and extract masked IOCs."""
        tool_name = "apk_decompile_and_extract_iocs"
        started = time.monotonic()
        if max_strings < 1:
            return error_envelope(
                tool_name=tool_name,
                error_code="INVALID_ARGUMENT",
                message="max_strings must be >= 1",
                provider_mode=ProviderMode.LIVE,
                started_at=started,
                tainted=True,
            )
        bounded_max_strings = min(max_strings, 50_000)

        try:
            path = _validate_artifact_path(artifact_path)
            inspect_zip_archive(path)
            warnings: list[str] = []
            decompiler_used = "androguard_fallback"
            extracted_strings: list[str] = []
            truncated = False

            if prefer_jadx:
                used_jadx, jadx_strings, jadx_truncated, jadx_warnings = decompile_with_jadx(
                    path,
                    max_strings=bounded_max_strings,
                )
                warnings.extend(jadx_warnings)
                if used_jadx:
                    decompiler_used = "jadx"
                    extracted_strings = jadx_strings
                    truncated = jadx_truncated

            if decompiler_used != "jadx":
                extracted_strings, truncated, fb_warnings = scan_archive_for_strings(
                    path,
                    max_strings=bounded_max_strings,
                )
                warnings.extend(fb_warnings)
        except (ArchiveSecurityError, ValueError) as exc:
            err_code = exc.error_code if isinstance(exc, ArchiveSecurityError) else "PATH_FORBIDDEN"
            msg = exc.detail if isinstance(exc, ArchiveSecurityError) else str(exc)
            return error_envelope(
                tool_name=tool_name,
                error_code=err_code,
                message=msg,
                provider_mode=ProviderMode.LIVE,
                started_at=started,
                tainted=True,
            )

        settings = get_settings()
        exec_mode = ExecutionMode(settings.execution_mode)
        iocs = extract_iocs_from_strings(
            extracted_strings,
            execution_mode=exec_mode,
        )
        enhanced, enh_warnings = run_enhanced_static_c2_scan(
            path,
            dex_strings=extracted_strings,
            execution_mode=exec_mode,
        )
        warnings.extend(enh_warnings)

        def _merge(base: list[str], extra: list[str]) -> list[str]:
            seen_m = set(base)
            out_m = list(base)
            for item in extra:
                if item and item not in seen_m:
                    seen_m.add(item)
                    out_m.append(item)
            return out_m

        iocs["hardcoded_urls"] = _merge(iocs.get("hardcoded_urls", []), enhanced.get("hardcoded_urls", []))
        iocs["hardcoded_ips"] = _merge(iocs.get("hardcoded_ips", []), enhanced.get("hardcoded_ips", []))
        iocs["firebase_urls"] = _merge(iocs.get("firebase_urls", []), enhanced.get("firebase_urls", []))
        iocs["upi_ids"] = _merge(iocs.get("upi_ids", []), enhanced.get("upi_ids", []))
        iocs["phone_numbers"] = _merge(iocs.get("phone_numbers", []), enhanced.get("phone_numbers", []))
        existing_bot_hashes = {str(b.get("token_sha256", "")) for b in iocs.get("telegram_bots", [])}
        for bot in enhanced.get("telegram_bots", []):
            sha = str(bot.get("token_sha256", ""))
            if sha and sha not in existing_bot_hashes:
                existing_bot_hashes.add(sha)
                iocs.setdefault("telegram_bots", []).append(bot)

        data: dict[str, Any] = {
            "decompiler_used": decompiler_used,
            **iocs,
            "websocket_urls": enhanced.get("websocket_urls", []),
            "ioc_provenance": enhanced.get("ioc_provenance", []),
            "static_c2_stats": enhanced.get("static_c2_stats", {}),
            "truncated": truncated,
        }
        return build_envelope(
            tool_name=tool_name,
            data=data,
            provider_mode=ProviderMode.LIVE,
            tainted=True,
            started_at=started,
            warnings=warnings,
        )

    @server.tool()
    def apk_inspect_native_libraries(
        artifact_path: str,
        use_ghidra_stub: bool = False,
    ) -> ToolEnvelope:
        """Inspect ELF .so native libraries with pyelftools and optional Ghidra stub adapter."""
        tool_name = "apk_inspect_native_libraries"
        started = time.monotonic()
        try:
            path = _validate_artifact_path(artifact_path)
            libraries, warnings = inspect_native_libraries(
                path,
                use_ghidra_stub=use_ghidra_stub,
            )
        except (ArchiveSecurityError, ValueError) as exc:
            err_code = exc.error_code if isinstance(exc, ArchiveSecurityError) else "PATH_FORBIDDEN"
            msg = exc.detail if isinstance(exc, ArchiveSecurityError) else str(exc)
            return error_envelope(
                tool_name=tool_name,
                error_code=err_code,
                message=msg,
                provider_mode=ProviderMode.LIVE,
                started_at=started,
                tainted=True,
            )

        return build_envelope(
            tool_name=tool_name,
            data={"libraries": libraries},
            provider_mode=ProviderMode.LIVE,
            tainted=True,
            started_at=started,
            warnings=warnings,
        )

    @server.tool()
    def apk_scan_yara_and_fingerprint(
        artifact_path: str,
        rules_dir: str | None = None,
    ) -> ToolEnvelope:
        """Decompress APK entries safely, run YARA rules, and compute structural fingerprints."""
        tool_name = "apk_scan_yara_and_fingerprint"
        started = time.monotonic()
        try:
            path = _validate_artifact_path(artifact_path)
            validated_rules_dir = _validate_rules_dir(rules_dir)
            inspection = inspect_zip_archive(path)
            yara_matches = scan_zip_entries(
                path,
                rules_dir=validated_rules_dir,
            )
            opcode_ngrams_hash = _compute_opcode_ngrams_hash(path, inspection.entry_names)
        except (ArchiveSecurityError, ValueError) as exc:
            err_code = exc.error_code if isinstance(exc, ArchiveSecurityError) else "PATH_FORBIDDEN"
            msg = exc.detail if isinstance(exc, ArchiveSecurityError) else str(exc)
            return error_envelope(
                tool_name=tool_name,
                error_code=err_code,
                message=msg,
                provider_mode=ProviderMode.LIVE,
                started_at=started,
                tainted=True,
            )
        except FileNotFoundError as exc:
            return error_envelope(
                tool_name=tool_name,
                error_code="YARA_RULES_NOT_FOUND",
                message=str(exc),
                provider_mode=ProviderMode.LIVE,
                started_at=started,
                tainted=True,
            )

        warnings: list[str] = list(inspection.warnings)
        manifest_tokens: list[str] = []
        try:
            manifest_info, manifest_warnings = _parse_manifest_from_archive(path)
            warnings.extend(manifest_warnings)
            for perm_item in manifest_info["permissions"]:
                manifest_tokens.append(f"perm:{perm_item['permission']}")
            for comp in manifest_info["exported_components"]:
                manifest_tokens.append(f"exported:{comp}")
            for flag_k, flag_v in sorted(manifest_info["application_flags"].items()):
                manifest_tokens.append(f"flag:{flag_k}={str(flag_v).lower()}")
        except (FileNotFoundError, ValueError, RuntimeError, ET.ParseError, ArchiveSecurityError) as exc:
            warnings.append(f"manifest_fingerprint_skipped:{exc}")

        manifest_perm_hash = compute_structural_fingerprint(manifest_tokens)
        structural_tokens = [f"entry:{name}" for name in inspection.entry_names]
        structural_tokens.extend(
            f"yara:{m['namespace']}:{m['rule']}" for m in yara_matches
        )
        structural_tokens.extend(manifest_tokens)
        structural_tokens.append(f"opcode_ngrams:{opcode_ngrams_hash}")
        structural_tokens.append(f"manifest_perm:{manifest_perm_hash}")
        structural_fingerprint_sha256 = compute_structural_fingerprint(structural_tokens)

        data: dict[str, Any] = {
            "yara_matches": yara_matches,
            "structural_fingerprint_sha256": structural_fingerprint_sha256,
            "opcode_ngrams_hash": opcode_ngrams_hash,
            "manifest_perm_hash": manifest_perm_hash,
        }
        return build_envelope(
            tool_name=tool_name,
            data=data,
            provider_mode=ProviderMode.LIVE,
            tainted=True,
            started_at=started,
            warnings=warnings,
        )

    @server.tool()
    def apk_list_archive_and_build_artifacts(artifact_path: str) -> ToolEnvelope:
        """Scan archive entries for build paths, Kotlin metadata, packer markers, and properties."""
        tool_name = "apk_list_archive_and_build_artifacts"
        started = time.monotonic()
        try:
            path = _validate_artifact_path(artifact_path)
            inspection = inspect_zip_archive(path)
        except (ArchiveSecurityError, ValueError) as exc:
            err_code = exc.error_code if isinstance(exc, ArchiveSecurityError) else "PATH_FORBIDDEN"
            msg = exc.detail if isinstance(exc, ArchiveSecurityError) else str(exc)
            return error_envelope(
                tool_name=tool_name,
                error_code=err_code,
                message=msg,
                provider_mode=ProviderMode.LIVE,
                started_at=started,
                tainted=True,
            )

        warnings: list[str] = list(inspection.warnings)
        developer_build_paths: list[str] = []
        seen_paths: set[str] = set()
        kotlin_metadata: list[str] = []
        seen_kotlin: set[str] = set()
        packer_markers: list[str] = []
        seen_packers: set[str] = set()
        build_properties: dict[str, str] = {}

        def _add_unique(target: list[str], seen: set[str], value: str) -> None:
            if value and value not in seen:
                seen.add(value)
                target.append(value)

        from mcp_servers.mcp_apk_re.packer_detector import detect_packer

        dex_blobs: list[tuple[str, bytes]] = []
        asset_blobs: list[tuple[str, bytes]] = []

        with zipfile.ZipFile(path, mode="r") as zf:
            for name in inspection.entry_names:
                lower = name.lower()
                if lower.endswith(".kotlin_module") or lower.endswith(".kotlin_builtins") or lower.startswith("kotlin/"):
                    _add_unique(kotlin_metadata, seen_kotlin, name)
                for needle, label in _PACKER_PATH_MARKERS:
                    if needle in lower:
                        _add_unique(packer_markers, seen_packers, f"packer_entry:{label}:{name}")

                if name.endswith("/"):
                    continue
                if Path(lower).suffix in _SKIP_TEXT_SCAN_EXTS:
                    continue

                try:
                    raw = safe_read_zip_member(
                        zf,
                        name,
                        max_entry_bytes=_MAX_BUILD_ARTIFACT_ENTRY_BYTES,
                    )
                except ArchiveSecurityError as exc:
                    warnings.append(f"artifact_entry_skipped:{name}:{exc.error_code}")
                    continue

                if lower.startswith("classes") and lower.endswith(".dex"):
                    dex_blobs.append((name, raw))
                    if len(raw) >= _HIGH_ENTROPY_MIN_BYTES:
                        entropy = _shannon_entropy(raw)
                        if entropy > _HIGH_ENTROPY_THRESHOLD:
                            _add_unique(
                                packer_markers,
                                seen_packers,
                                f"high_entropy_dex:{name}:{entropy:.2f}",
                            )
                elif lower.startswith("assets/") and len(raw) >= _HIGH_ENTROPY_MIN_BYTES:
                    asset_blobs.append((name, raw))

                decoded = raw.decode("utf-8", errors="ignore")
                decoded_lower = decoded.lower()

                for match in _DEV_BUILD_PATH_RE.finditer(decoded):
                    candidate = match.group(0).rstrip(".,;:")
                    validated = validate_ioc(IOCType.DEV_BUILD_PATH, candidate)
                    if validated is not None:
                        _add_unique(developer_build_paths, seen_paths, validated.normalized_value)

                if "lkotlin/metadata;" in decoded_lower or "@kotlin.metadata" in decoded_lower:
                    _add_unique(kotlin_metadata, seen_kotlin, f"kotlin_metadata_marker:{name}")

                for needle, label in _PACKER_TEXT_MARKERS:
                    if needle in decoded_lower:
                        _add_unique(packer_markers, seen_packers, f"packer_marker:{label}:{name}")

                if lower.endswith(".properties"):
                    for line in decoded.splitlines():
                        stripped = line.strip()
                        if not stripped or stripped.startswith(("#", "!")):
                            continue
                        if "=" in stripped:
                            key, val = stripped.split("=", 1)
                            clean_key = key.strip()
                            if clean_key:
                                build_properties[clean_key] = val.strip()

        assessment = detect_packer(
            entry_names=inspection.entry_names,
            dex_blobs=dex_blobs,
            asset_blobs=asset_blobs,
            frida_mcp_url=os.getenv("FRIDA_MCP_URL", ""),
        )
        for sig in assessment.matched_signatures:
            _add_unique(packer_markers, seen_packers, sig)

        data: dict[str, Any] = {
            "developer_build_paths": developer_build_paths,
            "kotlin_metadata": kotlin_metadata,
            "packer_obfuscation_markers": packer_markers,
            "build_properties": build_properties,
            "entry_names": inspection.entry_names,
            **assessment.to_dict(),
        }
        return build_envelope(
            tool_name=tool_name,
            data=data,
            provider_mode=ProviderMode.LIVE,
            tainted=True,
            started_at=started,
            warnings=warnings,
        )


def create_mcp_server(*, host: str = "127.0.0.1", port: int = 8101) -> FastMCP:
    """Create and configure the mcp_apk_re FastMCP server with all 7 tools."""
    server = FastMCP("mcp-apk-re", stateless_http=True, host=host, port=port)
    _register_tools(server)
    return server


mcp = create_mcp_server(
    host=os.getenv("MCP_HOST", "127.0.0.1"),
    port=int(os.getenv("MCP_PORT", "8101")),
)


def main() -> None:
    global _ENFORCE_VAULT_CONTAINMENT
    parser = argparse.ArgumentParser(description="PROJECT ADHIKSHA mcp_apk_re FastMCP server")
    parser.add_argument(
        "--transport",
        choices=("stdio", "streamable-http"),
        default="stdio",
        help="MCP transport protocol",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host for streamable-http")
    parser.add_argument("--port", type=int, default=8101, help="Bind port for streamable-http")
    args = parser.parse_args()

    if args.transport == "streamable-http":
        _ENFORCE_VAULT_CONTAINMENT = True
    server = create_mcp_server(host=args.host, port=args.port)
    server.run(transport=args.transport)


if __name__ == "__main__":
    main()
