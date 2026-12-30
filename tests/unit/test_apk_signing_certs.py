"""Unit tests for APK Signature Scheme v3/v2/v1 extraction and SignCert graph linking."""

from __future__ import annotations

import datetime as dt
import hashlib
import sys
import types
import zipfile
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from mcp_servers.mcp_apk_re.analyzer_androguard import extract_apk_certificates_with_androguard

from adhiksha.graph.entity_resolution import resolve_case_entities
from adhiksha.schemas.analysis import APKAnalysisResult
from adhiksha.schemas.enums import CrimeCategory, ExecutionMode, NodeLabel


def _make_self_signed_der(cn: str) -> tuple[bytes, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=365))
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    return der, hashlib.sha256(der).hexdigest()


def _install_fake_androguard(
    monkeypatch: Any,
    *,
    v3: list[bytes] = (),
    v2: list[bytes] = (),
    v1: list[bytes] = (),
    generic: list[bytes] = (),
) -> None:
    class _FakeAPK:
        def __init__(self, _path: str) -> None:
            pass

        def get_certificates_der_v3(self) -> list[bytes]:
            return list(v3)

        def get_certificates_der_v2(self) -> list[bytes]:
            return list(v2)

        def get_certificates_der_v1(self) -> list[bytes]:
            return list(v1)

        def get_certificates(self) -> list[bytes]:
            return list(generic)

    mod = types.ModuleType("androguard.core.apk")
    mod.APK = _FakeAPK  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "androguard", types.ModuleType("androguard"))
    monkeypatch.setitem(sys.modules, "androguard.core", types.ModuleType("androguard.core"))
    monkeypatch.setitem(sys.modules, "androguard.core.apk", mod)


def _make_minimal_apk_zip(path: Path) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"<manifest package='com.test.app'/>")
    return path


def test_cert_extraction_priority_v3_over_v2_and_v1(monkeypatch: Any, tmp_path: Path) -> None:
    apk = _make_minimal_apk_zip(tmp_path / "v3.apk")
    der_v3, _ = _make_self_signed_der("Signer V3")
    der_v2, _ = _make_self_signed_der("Signer V2")
    der_v1, _ = _make_self_signed_der("Signer V1")
    _install_fake_androguard(monkeypatch, v3=[der_v3], v2=[der_v2], v1=[der_v1])

    certs, warnings = extract_apk_certificates_with_androguard(apk)
    assert len(certs) == 1
    assert certs[0][1] == "v3"
    assert certs[0][0] == der_v3
    assert warnings == []


def test_cert_extraction_falls_back_to_v2_without_meta_inf(monkeypatch: Any, tmp_path: Path) -> None:
    apk = _make_minimal_apk_zip(tmp_path / "v2only.apk")
    der_v2, sha_v2 = _make_self_signed_der("Modern Release V2")
    _install_fake_androguard(monkeypatch, v3=[], v2=[der_v2], v1=[])

    certs, _ = extract_apk_certificates_with_androguard(apk)
    assert len(certs) == 1
    assert certs[0][1] == "v2"
    assert hashlib.sha256(certs[0][0]).hexdigest() == sha_v2


def test_cert_extraction_falls_back_to_v1_and_generic(monkeypatch: Any, tmp_path: Path) -> None:
    apk = _make_minimal_apk_zip(tmp_path / "v1only.apk")
    der_v1, _ = _make_self_signed_der("Legacy Signer V1")
    _install_fake_androguard(monkeypatch, v3=[], v2=[], v1=[der_v1])

    certs, _ = extract_apk_certificates_with_androguard(apk)
    assert len(certs) == 1
    assert certs[0][1] == "v1"

    der_gen, _ = _make_self_signed_der("Generic Signer")
    _install_fake_androguard(monkeypatch, v3=[], v2=[], v1=[], generic=[der_gen])
    certs_g, _ = extract_apk_certificates_with_androguard(apk)
    assert len(certs_g) == 1
    assert certs_g[0][1] == "v1"
    assert certs_g[0][0] == der_gen


def test_signcert_graph_nodes_link_across_two_firs() -> None:
    _, shared_cert_sha = _make_self_signed_der("Shared Syndicate Signer")
    apk_a = APKAnalysisResult(
        artifact_id="art_a",
        sha256="a" * 64,
        package_name="com.scam.alpha",
        decompiler_used="androguard_fallback",
        risk_score=75,
        signing_cert_sha256=shared_cert_sha,
        signing_cert_issuer="CN=Shared Syndicate Signer",
        signing_cert_subject="CN=Shared Syndicate Signer",
        signing_cert_scheme="v2",
        signing_cert_serial="abcd1234",
        tool_call_ids=["tc_a"],
    )
    apk_b = APKAnalysisResult(
        artifact_id="art_b",
        sha256="b" * 64,
        package_name="com.scam.beta",
        decompiler_used="androguard_fallback",
        risk_score=80,
        signing_cert_sha256=shared_cert_sha,
        signing_cert_issuer="CN=Shared Syndicate Signer",
        signing_cert_subject="CN=Shared Syndicate Signer",
        signing_cert_scheme="v3",
        signing_cert_serial="abcd1234",
        tool_call_ids=["tc_b"],
    )

    nodes_a, edges_a = resolve_case_entities(
        case_id="FIR-2026-A",
        crime_category=CrimeCategory.FAKE_GOVT_UTILITY_APK,
        status="completed",
        created_at_utc="2026-12-30T00:00:00Z",
        execution_mode=ExecutionMode.LIVE,
        apk_results=[apk_a],
    )
    nodes_b, edges_b = resolve_case_entities(
        case_id="FIR-2026-B",
        crime_category=CrimeCategory.FAKE_GOVT_UTILITY_APK,
        status="completed",
        created_at_utc="2026-12-30T00:05:00Z",
        execution_mode=ExecutionMode.LIVE,
        apk_results=[apk_b],
    )

    cert_nodes_a = [n for n in nodes_a if n.label == NodeLabel.SIGNING_CERT]
    cert_nodes_b = [n for n in nodes_b if n.label == NodeLabel.SIGNING_CERT]
    assert len(cert_nodes_a) == 1
    assert len(cert_nodes_b) == 1
    assert cert_nodes_a[0].node_id == cert_nodes_b[0].node_id
    assert cert_nodes_a[0].properties.get("sig_scheme") == "v2"
    assert cert_nodes_a[0].properties.get("serial_hex") == "abcd1234"
    assert cert_nodes_b[0].properties.get("sig_scheme") == "v3"
    assert any(e.target_id == cert_nodes_a[0].node_id for e in edges_a)
    assert any(e.target_id == cert_nodes_b[0].node_id for e in edges_b)
