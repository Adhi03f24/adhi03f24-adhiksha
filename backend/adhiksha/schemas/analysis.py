"""Reverse-engineering, OCR, and OSINT pivot result schemas."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from adhiksha.schemas.enums import ProviderMode


class PermissionRiskItem(BaseModel):
    permission: str
    risk_level: Literal["critical", "high", "medium", "low"]
    category: str
    rationale: str


class APKAnalysisResult(BaseModel):
    artifact_id: str
    sha256: str
    package_name: str
    version_name: str | None = None
    version_code: int | None = None
    min_sdk: int | None = None
    target_sdk: int | None = None
    decompiler_used: Literal["jadx", "androguard_fallback", "demo_synthetic"]
    permissions: list[PermissionRiskItem] = Field(default_factory=list)
    risk_score: int = Field(ge=0, le=100)
    exported_components: list[str] = Field(default_factory=list)
    signing_cert_sha256: str | None = None
    signing_cert_issuer: str | None = None
    signing_cert_subject: str | None = None
    signing_cert_scheme: str | None = None
    signing_cert_serial: str | None = None
    signing_cert_valid_from: str | None = None
    signing_cert_valid_to: str | None = None
    hardcoded_urls: list[str] = Field(default_factory=list)
    websocket_urls: list[str] = Field(default_factory=list)
    hardcoded_ips: list[str] = Field(default_factory=list)
    ioc_provenance: list[dict[str, Any]] = Field(default_factory=list)
    telegram_bots_masked: list[dict[str, Any]] = Field(default_factory=list)
    firebase_urls: list[str] = Field(default_factory=list)
    embedded_api_keys_masked: list[dict[str, str]] = Field(default_factory=list)
    developer_build_paths: list[str] = Field(default_factory=list)
    obfuscation_markers: list[str] = Field(default_factory=list)
    native_libraries: list[dict[str, Any]] = Field(default_factory=list)
    yara_matches: list[dict[str, Any]] = Field(default_factory=list)
    code_fingerprint_sha256: str | None = None
    tool_call_ids: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class RedirectHop(BaseModel):
    hop_index: int
    url: str
    status_code: int
    location: str | None = None
    remote_ip: str | None = None
    headers_subset: dict[str, str] = Field(default_factory=dict)


class WebAnalysisResult(BaseModel):
    seed_url: str
    final_url: str
    redirect_chain: list[RedirectHop] = Field(default_factory=list)
    http_status: int
    page_title_sanitized: str = ""
    dom_snapshot_artifact_id: str | None = None
    screenshot_artifact_id: str | None = None
    egress_log_artifact_id: str | None = None
    intercepted_xhr_endpoints: list[dict[str, Any]] = Field(default_factory=list)
    js_bundle_findings: list[dict[str, Any]] = Field(default_factory=list)
    tls_cert: dict[str, Any] | None = None
    favicon_mmh3: str | None = None
    tracker_ids: list[str] = Field(default_factory=list)
    yara_matches: list[dict[str, Any]] = Field(default_factory=list)
    sandbox_container_id_prefix: str | None = None
    tool_call_ids: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)


class OSINTPivotResult(BaseModel):
    pivot_id: str
    pivot_depth: int = Field(ge=0)
    query_ioc_id: str
    query_ioc_value: str
    adapter_name: str
    tool_name: str
    provider_mode: ProviderMode
    tool_call_id: str
    summary: str
    discovered_ioc_ids: list[str] = Field(default_factory=list)
    infra_edges: list[dict[str, Any]] = Field(default_factory=list)
    raw_evidence_sha256: str
    error_code: str | None = None
    duration_ms: int = Field(ge=0)
