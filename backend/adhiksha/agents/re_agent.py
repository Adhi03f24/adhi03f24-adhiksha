"""Node 2 — Reverse Engineering & Sandbox Agent (mcp-apk-re + mcp-web-re + firewall)."""

from __future__ import annotations

import asyncio
import datetime as dt
from typing import Any

from pydantic import BaseModel

from adhiksha.agents.mcp_client import MCPToolClient
from adhiksha.api.events import EventBus
from adhiksha.config import Settings
from adhiksha.ledger.base import sha256_text
from adhiksha.ledger.vault import EvidenceVault
from adhiksha.llm.prompts.re_synthesis_prompt import RE_SYNTH_SYSTEM_PROMPT
from adhiksha.llm.router import build_llm
from adhiksha.llm.structured import invoke_structured_safe
from adhiksha.schemas.action import DataGapItem
from adhiksha.schemas.analysis import (
    APKAnalysisResult,
    PermissionRiskItem,
    RedirectHop,
    WebAnalysisResult,
)
from adhiksha.schemas.artifacts import IOCRecord, UntrustedTextWrapper
from adhiksha.schemas.enums import ConfidenceLevel, ExecutionMode, IOCType, ProviderMode
from adhiksha.schemas.ledger import LedgerRef
from adhiksha.schemas.state import InvestigationState
from adhiksha.security.firewall import sanitize_apk_strings, sanitize_untrusted_text
from adhiksha.security.ioc_validator import validate_ioc


class _RESynthOut(BaseModel):
    summary: str
    key_indicators: list[str]
    taint_acknowledged: bool


def _add_ioc(
    bucket: list[IOCRecord],
    ioc_type: IOCType,
    raw_value: str,
    *,
    exec_mode: ExecutionMode,
    tool_call_id: str,
    provider_mode: ProviderMode,
    source_artifact_id: str | None = None,
    confidence: ConfidenceLevel = ConfidenceLevel.CONFIRMED,
    display_override: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> None:
    validated = validate_ioc(ioc_type, raw_value, execution_mode=exec_mode)
    if validated is None:
        return
    bucket.append(
        IOCRecord(
            ioc_id=validated.ioc_id,
            ioc_type=validated.ioc_type,
            normalized_value=validated.normalized_value,
            display_value=display_override or validated.display_value,
            raw_value_hash=validated.raw_value_hash,
            source_artifact_id=source_artifact_id,
            source_tool_call_id=tool_call_id,
            discovered_by_agent="re_agent",
            confidence=confidence,
            provider_mode=provider_mode,
            first_seen_utc=dt.datetime.now(dt.UTC),
            tags=list(validated.tags),
            metadata=dict(metadata or {}),
        )
    )


async def run_re_agent(
    state: InvestigationState,
    *,
    settings: Settings,
    mcp_client: MCPToolClient,
    vault: EvidenceVault,
    event_bus: EventBus,
) -> dict[str, Any]:
    case_id = state["case_id"]
    exec_mode: ExecutionMode = state["execution_mode"]
    event_bus.publish(case_id=case_id, event_type="agent.started", agent="re_agent")

    apk_results: list[APKAnalysisResult] = list(state.get("apk_results", []))
    web_results: list[WebAnalysisResult] = list(state.get("web_results", []))
    new_iocs: list[IOCRecord] = []
    wrappers: list[UntrustedTextWrapper] = []
    gaps: list[DataGapItem] = []
    refs: list[LedgerRef] = []

    # --- 1. Static APK Forensics (all 7 mcp_apk_re tools) ---
    for art in state.get("artifacts", []):
        if art.artifact_type != "apk":
            continue
        apk_path = str(vault.resolve_safe(art.vault_relpath))
        tc_ids: list[str] = []
        warnings: list[str] = []

        env_hash, ref = await mcp_client.call_tool(
            "mcp_apk_re",
            "apk_compute_hashes_and_metadata",
            {"artifact_path": apk_path},
            case_id=case_id,
            agent_name="re_agent",
            artifact_sha256=art.sha256,
        )
        refs.append(ref)
        tc_ids.append(env_hash.tool_call_id)

        pmode = ProviderMode.DEMO_FIXTURE if exec_mode == ExecutionMode.DEMO else ProviderMode.LIVE
        if env_hash.error_code in {"ARCHIVE_INVALID_ZIP", "ARCHIVE_TOO_LARGE", "ARCHIVE_TOTAL_TOO_LARGE"}:
            # Avoid 6 guaranteed duplicate archive-limit/format failures on invalid or oversized uploads.
            warnings.append(f"apk_compute_hashes_and_metadata:{env_hash.error_code}")
            gaps.append(
                DataGapItem(
                    source="mcp_apk_re.apk_compute_hashes_and_metadata",
                    reason=(
                        f"Uploaded file '{art.filename}' is not a valid APK/ZIP archive "
                        f"({env_hash.error}). Remaining static APK tools skipped."
                    ),
                    impact="high",
                    remediation_hint="Upload a valid signed/unsigned Android APK (ZIP archive).",
                )
            )
            apk_results.append(
                APKAnalysisResult(
                    artifact_id=art.artifact_id,
                    sha256=art.sha256,
                    package_name="unknown",
                    decompiler_used="androguard_fallback",
                    risk_score=0,
                    tool_call_ids=tc_ids,
                    warnings=warnings,
                )
            )
            _add_ioc(
                new_iocs,
                IOCType.APK_SHA256,
                art.sha256,
                exec_mode=exec_mode,
                tool_call_id=env_hash.tool_call_id,
                provider_mode=pmode,
                source_artifact_id=art.artifact_id,
                display_override="unknown",
                metadata={"package_name": "unknown", "risk_score": 0, "invalid_zip": True},
            )
            continue

        env_man, ref = await mcp_client.call_tool(
            "mcp_apk_re",
            "apk_extract_manifest_and_permissions",
            {"artifact_path": apk_path},
            case_id=case_id,
            agent_name="re_agent",
            artifact_sha256=art.sha256,
        )
        refs.append(ref)
        tc_ids.append(env_man.tool_call_id)

        env_cert, ref = await mcp_client.call_tool(
            "mcp_apk_re",
            "apk_extract_signing_certificate",
            {"artifact_path": apk_path},
            case_id=case_id,
            agent_name="re_agent",
            artifact_sha256=art.sha256,
        )
        refs.append(ref)
        tc_ids.append(env_cert.tool_call_id)

        env_decomp, ref = await mcp_client.call_tool(
            "mcp_apk_re",
            "apk_decompile_and_extract_iocs",
            {"artifact_path": apk_path, "prefer_jadx": True},
            case_id=case_id,
            agent_name="re_agent",
            artifact_sha256=art.sha256,
        )
        refs.append(ref)
        tc_ids.append(env_decomp.tool_call_id)

        env_elf, ref = await mcp_client.call_tool(
            "mcp_apk_re",
            "apk_inspect_native_libraries",
            {"artifact_path": apk_path, "use_ghidra_stub": False},
            case_id=case_id,
            agent_name="re_agent",
            artifact_sha256=art.sha256,
        )
        refs.append(ref)
        tc_ids.append(env_elf.tool_call_id)

        env_yara, ref = await mcp_client.call_tool(
            "mcp_apk_re",
            "apk_scan_yara_and_fingerprint",
            {"artifact_path": apk_path},
            case_id=case_id,
            agent_name="re_agent",
            artifact_sha256=art.sha256,
        )
        refs.append(ref)
        tc_ids.append(env_yara.tool_call_id)

        env_build, ref = await mcp_client.call_tool(
            "mcp_apk_re",
            "apk_list_archive_and_build_artifacts",
            {"artifact_path": apk_path},
            case_id=case_id,
            agent_name="re_agent",
            artifact_sha256=art.sha256,
        )
        refs.append(ref)
        tc_ids.append(env_build.tool_call_id)

        # P1-9: Surface every mcp_apk_re tool failure as a structured DataGapItem.
        for tname, env_obj, impact_lvl, hint in (
            ("apk_compute_hashes_and_metadata", env_hash, "medium", "Verify APK exists and is readable by the isolated mcp-apk-re worker."),
            ("apk_extract_manifest_and_permissions", env_man, "high", "Install androguard inside mcp-apk-re for binary AXML parsing."),
            ("apk_extract_signing_certificate", env_cert, "medium", "Check META-INF signature block; APK may use v2/v3 signing only."),
            ("apk_decompile_and_extract_iocs", env_decomp, "high", "Ensure jadx/androguard is available inside mcp-apk-re container."),
            ("apk_inspect_native_libraries", env_elf, "low", "Verify pyelftools is installed or configure GHIDRA_MCP_URL."),
            ("apk_scan_yara_and_fingerprint", env_yara, "medium", "Ensure yara-python and compiled rules are mounted in mcp-apk-re."),
            ("apk_list_archive_and_build_artifacts", env_build, "medium", "Check archive integrity and size/zip-bomb guardrails."),
        ):
            if env_obj.error:
                warnings.append(f"{tname}:{env_obj.error_code or 'ERROR'}")
                gaps.append(
                    DataGapItem(
                        source=f"mcp_apk_re.{tname}",
                        reason=env_obj.error,
                        impact=impact_lvl,  # type: ignore[arg-type]
                        remediation_hint=hint,
                    )
                )

        # Alert officer immediately if commercial packer / encrypted DEX requires Frida runtime unpacking.
        if env_build.data.get("packer_detected"):
            family = str(env_build.data.get("packer_family") or "Unknown Packer")
            max_ent = env_build.data.get("max_dex_entropy", 0.0)
            warnings.append(f"packer_detected:{family}")
            gaps.append(
                DataGapItem(
                    source=f"apk_packer_detector:{art.filename}",
                    reason=(
                        f"Commercial packer/obfuscation detected ({family}, max DEX entropy={max_ent}). "
                        "Static extraction alone may miss runtime-decrypted C2 URLs."
                    ),
                    impact="high",
                    remediation_hint=(
                        "Run runtime DEX dumping inside an isolated Android/Frida VM "
                        "(configure FRIDA_MCP_URL) before closing attribution."
                    ),
                )
            )

        # Firewall every extracted APK string list & injection probe before LLM contact.
        raw_strings_list: list[str] = []
        raw_strings_list.extend(str(u) for u in env_decomp.data.get("hardcoded_urls", []))
        raw_strings_list.extend(str(p) for p in env_build.data.get("developer_build_paths", []))
        for key in ("raw_strings_excerpt", "strings_excerpt_redacted", "injection_samples", "tainted_samples"):
            val = env_decomp.data.get(key)
            if isinstance(val, list):
                raw_strings_list.extend(str(x) for x in val)
            elif isinstance(val, str):
                raw_strings_list.append(val)
        # Also run firewall over raw text strings inside harmless zip entries (max bounded 16KB).
        if not raw_strings_list:
            raw_strings_list = [str(env_decomp.data)]
        apk_wrapper = sanitize_apk_strings(
            raw_strings_list,
            source_id=f"apk:{art.artifact_id}:strings",
            tool_call_id=env_decomp.tool_call_id,
        )
        wrappers.append(apk_wrapper)
        if apk_wrapper.injection_flags:
            event_bus.publish(
                case_id=case_id,
                event_type="security.injection_detected",
                agent="re_agent",
                payload={
                    "source_id": apk_wrapper.source_id,
                    "flags": apk_wrapper.injection_flags,
                    "sanitized_sha256": sha256_text(apk_wrapper.sanitized_text),
                },
                ledger_entry_hash=ref.entry_hash,
            )

        certs = env_cert.data.get("certs", []) or []
        primary_cert = certs[0] if certs else {}
        perms_raw = env_man.data.get("permissions", []) or []
        perms = [
            PermissionRiskItem(
                permission=str(p.get("permission", "")),
                risk_level=p.get("risk_level", "low"),
                category=str(p.get("category", "general")),
                rationale=str(p.get("rationale", "")),
            )
            for p in perms_raw
        ]
        decomp_used_raw = str(env_decomp.data.get("decompiler_used", "androguard_fallback"))
        decomp_used = (
            decomp_used_raw
            if decomp_used_raw in {"jadx", "androguard_fallback", "demo_synthetic"}
            else "androguard_fallback"
        )

        apk_res = APKAnalysisResult(
            artifact_id=art.artifact_id,
            sha256=art.sha256,
            package_name=str(env_man.data.get("package_name", "unknown")),
            version_name=env_man.data.get("version_name"),
            version_code=env_man.data.get("version_code"),
            min_sdk=env_man.data.get("min_sdk"),
            target_sdk=env_man.data.get("target_sdk"),
            decompiler_used=decomp_used,  # type: ignore[arg-type]
            permissions=perms,
            risk_score=int(env_man.data.get("risk_score", 0)),
            exported_components=[str(c) for c in env_man.data.get("exported_components", [])],
            signing_cert_sha256=primary_cert.get("sha256"),
            signing_cert_issuer=primary_cert.get("issuer"),
            signing_cert_subject=primary_cert.get("subject"),
            signing_cert_scheme=primary_cert.get("sig_scheme"),
            signing_cert_serial=primary_cert.get("serial_hex"),
            signing_cert_valid_from=primary_cert.get("valid_from"),
            signing_cert_valid_to=primary_cert.get("valid_to"),
            hardcoded_urls=[str(u) for u in env_decomp.data.get("hardcoded_urls", [])],
            websocket_urls=[str(u) for u in env_decomp.data.get("websocket_urls", [])],
            hardcoded_ips=[str(ip) for ip in env_decomp.data.get("hardcoded_ips", [])],
            ioc_provenance=[
                p for p in env_decomp.data.get("ioc_provenance", []) if isinstance(p, dict)
            ],
            telegram_bots_masked=list(env_decomp.data.get("telegram_bots", [])),
            firebase_urls=[str(fb) for fb in env_decomp.data.get("firebase_urls", [])],
            embedded_api_keys_masked=list(env_decomp.data.get("api_keys", [])),
            developer_build_paths=[str(p) for p in env_build.data.get("developer_build_paths", [])],
            obfuscation_markers=[str(m) for m in env_build.data.get("packer_obfuscation_markers", [])],
            native_libraries=list(env_elf.data.get("libraries", [])),
            yara_matches=list(env_yara.data.get("yara_matches", [])),
            code_fingerprint_sha256=env_yara.data.get("structural_fingerprint_sha256"),
            tool_call_ids=tc_ids,
            warnings=warnings,
        )
        apk_results.append(apk_res)

        # Register validated IOCs discovered by APK RE.
        _add_ioc(
            new_iocs,
            IOCType.APK_SHA256,
            art.sha256,
            exec_mode=exec_mode,
            tool_call_id=env_hash.tool_call_id,
            provider_mode=pmode,
            source_artifact_id=art.artifact_id,
            display_override=apk_res.package_name,
            metadata={"package_name": apk_res.package_name, "risk_score": apk_res.risk_score},
        )
        if apk_res.signing_cert_sha256:
            _add_ioc(
                new_iocs,
                IOCType.SIGNING_CERT_SHA256,
                apk_res.signing_cert_sha256,
                exec_mode=exec_mode,
                tool_call_id=env_cert.tool_call_id,
                provider_mode=pmode,
                source_artifact_id=art.artifact_id,
                metadata={
                    "issuer": apk_res.signing_cert_issuer or "",
                    "subject": apk_res.signing_cert_subject or "",
                    "sig_scheme": apk_res.signing_cert_scheme or "",
                    "serial_hex": apk_res.signing_cert_serial or "",
                    "is_debug_cert": bool(primary_cert.get("is_debug_cert", False)),
                },
            )
        for u in apk_res.hardcoded_urls:
            _add_ioc(new_iocs, IOCType.URL, u, exec_mode=exec_mode, tool_call_id=env_decomp.tool_call_id, provider_mode=pmode, source_artifact_id=art.artifact_id)
        for ip_val in apk_res.hardcoded_ips:
            _add_ioc(new_iocs, IOCType.IP, ip_val, exec_mode=exec_mode, tool_call_id=env_decomp.tool_call_id, provider_mode=pmode, source_artifact_id=art.artifact_id)
        for fb in apk_res.firebase_urls:
            _add_ioc(new_iocs, IOCType.FIREBASE_DB, fb, exec_mode=exec_mode, tool_call_id=env_decomp.tool_call_id, provider_mode=pmode, source_artifact_id=art.artifact_id)
        for tg in apk_res.telegram_bots_masked:
            if tg.get("token_sha256"):
                _add_ioc(
                    new_iocs,
                    IOCType.TELEGRAM_BOT_HASH,
                    str(tg["token_sha256"]),
                    exec_mode=exec_mode,
                    tool_call_id=env_decomp.tool_call_id,
                    provider_mode=pmode,
                    source_artifact_id=art.artifact_id,
                    display_override=str(tg.get("masked", "")),
                    metadata={"chat_ids": list(tg.get("chat_ids", []))},
                )
        for upi in env_decomp.data.get("upi_ids", []):
            _add_ioc(new_iocs, IOCType.UPI_ID, str(upi), exec_mode=exec_mode, tool_call_id=env_decomp.tool_call_id, provider_mode=pmode, source_artifact_id=art.artifact_id)
        for ph in env_decomp.data.get("phone_numbers", []):
            _add_ioc(new_iocs, IOCType.PHONE, str(ph), exec_mode=exec_mode, tool_call_id=env_decomp.tool_call_id, provider_mode=pmode, source_artifact_id=art.artifact_id)
        for dp in apk_res.developer_build_paths:
            _add_ioc(new_iocs, IOCType.DEV_BUILD_PATH, dp, exec_mode=exec_mode, tool_call_id=env_build.tool_call_id, provider_mode=pmode, source_artifact_id=art.artifact_id)
        if apk_res.code_fingerprint_sha256:
            _add_ioc(new_iocs, IOCType.YARA_KIT_HASH, apk_res.code_fingerprint_sha256, exec_mode=exec_mode, tool_call_id=env_yara.tool_call_id, provider_mode=pmode, source_artifact_id=art.artifact_id)

    # --- 2. Dynamic Web RE (all 5 mcp_web_re tools) ---
    seed_url = state.get("seed_url")
    if seed_url:
        tc_ids = []
        env_det, ref = await mcp_client.call_tool(
            "mcp_web_re",
            "web_detonate_url_sandbox",
            {"url": seed_url, "execution_mode": exec_mode.value},
            case_id=case_id,
            agent_name="re_agent",
        )
        refs.append(ref)
        tc_ids.append(env_det.tool_call_id)

        if env_det.error:
            gaps.append(
                DataGapItem(
                    source="mcp_web_re.web_detonate_url_sandbox",
                    reason=env_det.error,
                    impact="high",
                    remediation_hint="Ensure Docker sandbox is running for live URL detonation.",
                )
            )
        else:
            dom_text = str(env_det.data.get("dom_text_excerpt", ""))
            dom_wrapper = sanitize_untrusted_text(
                dom_text,
                source_id=f"web:{case_id}:dom",
                tool_call_id=env_det.tool_call_id,
            )
            wrappers.append(dom_wrapper)
            if dom_wrapper.injection_flags:
                event_bus.publish(
                    case_id=case_id,
                    event_type="security.injection_detected",
                    agent="re_agent",
                    payload={
                        "source_id": dom_wrapper.source_id,
                        "flags": dom_wrapper.injection_flags,
                        "sanitized_sha256": sha256_text(dom_wrapper.sanitized_text),
                    },
                    ledger_entry_hash=ref.entry_hash,
                )

            env_tls, ref = await mcp_client.call_tool(
                "mcp_web_re",
                "web_extract_tls_certificate",
                {"url": seed_url, "execution_mode": exec_mode.value},
                case_id=case_id,
                agent_name="re_agent",
            )
            refs.append(ref)
            tc_ids.append(env_tls.tool_call_id)

            env_fav, ref = await mcp_client.call_tool(
                "mcp_web_re",
                "web_compute_favicon_mmh3",
                {"url": seed_url, "execution_mode": exec_mode.value},
                case_id=case_id,
                agent_name="re_agent",
            )
            refs.append(ref)
            tc_ids.append(env_fav.tool_call_id)

            scripts = list(env_det.data.get("inline_scripts", []))
            if not scripts and env_det.data.get("script_contents"):
                scripts = list(env_det.data.get("script_contents", []))
            env_js, ref = await mcp_client.call_tool(
                "mcp_web_re",
                "web_analyze_js_bundles",
                {"scripts": scripts},
                case_id=case_id,
                agent_name="re_agent",
            )
            refs.append(ref)
            tc_ids.append(env_js.tool_call_id)

            env_wyara, ref = await mcp_client.call_tool(
                "mcp_web_re",
                "web_scan_yara_and_dom_fingerprint",
                {
                    "dom_text": dom_text,
                    "headers_json": dict(env_det.data.get("headers", {})),
                    "script_urls": list(env_det.data.get("script_urls", [])),
                },
                case_id=case_id,
                agent_name="re_agent",
            )
            refs.append(ref)
            tc_ids.append(env_wyara.tool_call_id)

            fav_mmh3 = env_fav.data.get("mmh3_32_signed")
            fav_str = str(fav_mmh3) if fav_mmh3 is not None else None
            tracker_ids: list[str] = []
            for finding in env_js.data.get("findings", []):
                tracker_ids.extend(str(t) for t in finding.get("analytics_ids", []))
                for fb in finding.get("firebase_refs", []):
                    _add_ioc(new_iocs, IOCType.FIREBASE_DB, str(fb), exec_mode=exec_mode, tool_call_id=env_js.tool_call_id, provider_mode=env_js.provider_mode)
                for tg in finding.get("telegram_bots", []):
                    if isinstance(tg, dict) and tg.get("token_sha256"):
                        _add_ioc(
                            new_iocs,
                            IOCType.TELEGRAM_BOT_HASH,
                            str(tg["token_sha256"]),
                            exec_mode=exec_mode,
                            tool_call_id=env_js.tool_call_id,
                            provider_mode=env_js.provider_mode,
                            display_override=str(tg.get("masked", "")),
                        )
            # Also extract tracker meta tags if present in headers/meta summary.
            for tid in env_det.data.get("tracker_ids", []):
                tracker_ids.append(str(tid))
            tracker_ids = sorted(set(tracker_ids))
            for tid in tracker_ids:
                _add_ioc(new_iocs, IOCType.ANALYTICS_ID, tid, exec_mode=exec_mode, tool_call_id=env_js.tool_call_id, provider_mode=env_det.provider_mode)

            if fav_str:
                _add_ioc(new_iocs, IOCType.FAVICON_MMH3, fav_str, exec_mode=exec_mode, tool_call_id=env_fav.tool_call_id, provider_mode=env_fav.provider_mode)

            hops = [
                RedirectHop(
                    hop_index=idx,
                    url=str(h.get("url", "")),
                    status_code=int(h.get("status_code", 200)),
                    location=h.get("location"),
                    remote_ip=h.get("remote_ip"),
                )
                for idx, h in enumerate(env_det.data.get("redirect_chain", []))
            ]
            web_results.append(
                WebAnalysisResult(
                    seed_url=seed_url,
                    final_url=str(env_det.data.get("final_url", seed_url)),
                    redirect_chain=hops,
                    http_status=int(env_det.data.get("http_status", 200)),
                    page_title_sanitized=sanitize_untrusted_text(
                        str(env_det.data.get("page_title", "")),
                        source_id=f"web:{case_id}:title",
                        tool_call_id=env_det.tool_call_id,
                    ).sanitized_text,
                    intercepted_xhr_endpoints=list(env_det.data.get("intercepted_xhr", [])),
                    js_bundle_findings=list(env_js.data.get("findings", [])),
                    tls_cert=env_tls.data if env_tls.data and not env_tls.error else None,
                    favicon_mmh3=fav_str,
                    tracker_ids=tracker_ids,
                    yara_matches=list(env_wyara.data.get("yara_matches", [])),
                    sandbox_container_id_prefix=env_det.data.get("container_id_prefix"),
                    tool_call_ids=tc_ids,
                    warnings=list(env_det.warnings),
                )
            )

    # Tool-free RE synthesis strictly inside <untrusted_artifact>.
    if wrappers:
        try:
            llm = build_llm(settings, role="re_synth")
            await asyncio.to_thread(
                invoke_structured_safe,
                llm,
                system_prompt=RE_SYNTH_SYSTEM_PROMPT,
                user_prompt=wrappers[-1].wrapped_xml,
                schema_cls=_RESynthOut,
                schema_name="re_synthesis",
                require_untrusted_delimiter=True,
            )
        except Exception as exc:
            gaps.append(
                DataGapItem(
                    source="re_agent.llm_synthesis",
                    reason=f"RE LLM synthesis unavailable ({type(exc).__name__}: {str(exc)[:200]})",
                    impact="low",
                    remediation_hint="Static/dynamic RE artifacts remain intact; verify LLM_PROVIDER availability.",
                )
            )

    event_bus.publish(
        case_id=case_id,
        event_type="agent.thought_summary",
        agent="re_agent",
        payload={
            "summary": f"Completed RE: {len(apk_results)} APK(s), {len(web_results)} web detonation(s), {len(new_iocs)} IOCs extracted."
        },
    )
    event_bus.publish(case_id=case_id, event_type="agent.completed", agent="re_agent")

    return {
        "apk_results": apk_results,
        "web_results": web_results,
        "iocs": new_iocs,
        "untrusted_wrappers": wrappers,
        "data_gaps": gaps,
        "ledger_refs": refs,
        "step_count": state.get("step_count", 0) + 1,
    }
