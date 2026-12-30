"""Pure-Python OASIS STIX 2.1 Threat-Intel Bundle exporter (CERT-In / MISP / Bank SOC standard)."""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from adhiksha.schemas.enums import ExecutionMode, IOCType, NodeLabel, ProviderMode
from adhiksha.schemas.graph import GraphEdge, GraphNode, SyndicateCluster
from adhiksha.security.secret_redactor import mask_telegram_token, redact_secrets

# Stable UUIDv5 namespace for deterministic STIX IDs across re-exports.
_ADHIKSHA_STIX_NS = uuid.uuid5(uuid.NAMESPACE_DNS, "adhiksha.local")
_TLP_AMBER_STRICT_ID = "marking-definition--826578e1-40ad-459f-bc0c-a52869e67c17"


def _stix_id(stix_type: str, canonical_key: str) -> str:
    return f"{stix_type}--{uuid.uuid5(_ADHIKSHA_STIX_NS, f'{stix_type}:{canonical_key}')}"


def _escape_stix_pattern(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _iso_z(value: str | datetime | None = None) -> str:
    if isinstance(value, datetime):
        return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    if isinstance(value, str) and value.strip():
        return value if value.endswith("Z") else f"{value}Z"
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _pattern_for_node(node: GraphNode) -> tuple[str, dict[str, Any]]:
    """Return (STIX 2.1 pattern string, x_adhiksha_* extension dict) without leaking secrets."""
    props = node.properties
    ext: dict[str, Any] = {"x_adhiksha_node_type": node.label.value}

    if node.label == NodeLabel.URL:
        val = _escape_stix_pattern(str(props.get("normalized_url", node.display_label)))
        return f"[url:value = '{val}']", ext
    if node.label == NodeLabel.DOMAIN:
        val = _escape_stix_pattern(str(props.get("fqdn", node.display_label)))
        return f"[domain-name:value = '{val}']", ext
    if node.label == NodeLabel.IP:
        ip_str = _escape_stix_pattern(str(props.get("ip", node.display_label)))
        kind = "ipv6-addr" if int(props.get("ip_version", 4)) == 6 else "ipv4-addr"
        return f"[{kind}:value = '{ip_str}']", ext
    if node.label in {NodeLabel.SIGNING_CERT, NodeLabel.SSL_CERT}:
        sha = _escape_stix_pattern(str(props.get("sha256", "")))
        return f"[x509-certificate:hashes.'SHA-256' = '{sha}']", ext
    if node.label == NodeLabel.FIREBASE_DB:
        val = _escape_stix_pattern(str(props.get("url", node.display_label)))
        ext["x_adhiksha_firebase_project"] = str(props.get("project_id", ""))
        return f"[url:value = '{val}']", ext
    if node.label == NodeLabel.TELEGRAM_BOT:
        # Never export raw bot token — hash & masked label only.
        token_sha = _escape_stix_pattern(str(props.get("token_sha256", "")))
        masked = str(props.get("masked_token", node.display_label))
        if "DEMO_FAKE_TOKEN" in masked or len(masked) > 30:
            masked, _ = mask_telegram_token(masked)
        ext["x_adhiksha_telegram_bot_masked"] = masked
        ext["x_adhiksha_telegram_bot_sha256"] = token_sha
        return f"[x-adhiksha-telegram-bot:token_sha256 = '{token_sha}']", ext
    if node.label == NodeLabel.UPI_ID:
        vpa = _escape_stix_pattern(str(props.get("vpa", node.display_label)))
        ext["x_adhiksha_upi_vpa"] = vpa
        ext["x_adhiksha_psp_handle"] = str(props.get("psp_handle", ""))
        return f"[x-adhiksha-upi:vpa = '{vpa}']", ext
    if node.label == NodeLabel.BANK_ACCOUNT:
        acct = _escape_stix_pattern(str(props.get("account_key", node.display_label)))
        ext["x_adhiksha_bank_ifsc"] = str(props.get("ifsc", ""))
        ext["x_adhiksha_bank_name"] = str(props.get("bank_name", ""))
        return f"[x-adhiksha-bank-account:account_key = '{acct}']", ext
    if node.label == NodeLabel.PHONE_NUMBER:
        tel = _escape_stix_pattern(str(props.get("e164", node.display_label)))
        ext["x_adhiksha_phone_e164"] = tel
        return f"[x-adhiksha-phone:e164 = '{tel}']", ext
    if node.label == NodeLabel.CRYPTO_WALLET:
        chain = _escape_stix_pattern(str(props.get("chain", "unknown")))
        addr = _escape_stix_pattern(str(props.get("address", node.display_label)))
        ext["x_adhiksha_crypto_chain"] = chain
        return f"[cryptocurrency-wallet:address = '{addr}' AND cryptocurrency-wallet:currency_symbol = '{chain.upper()}']", ext
    if node.label == NodeLabel.ALIAS:
        ns = _escape_stix_pattern(str(props.get("source_type", "alias")))
        handle = _escape_stix_pattern(str(props.get("handle", node.display_label)))
        if ns == "whois" and "@" in handle:
            return f"[email-addr:value = '{handle}']", ext
        ext["x_adhiksha_alias_namespace"] = ns
        return f"[user-account:user_id = '{handle}']", ext

    fallback = _escape_stix_pattern(node.display_label)
    ext["x_adhiksha_entity_label"] = node.label.value
    return f"[x-adhiksha-entity:value = '{fallback}']", ext


def export_stix_bundle(
    *,
    case_id: str,
    case_title: str,
    summary: str,
    execution_mode: ExecutionMode,
    created_at_utc: str,
    officer_unit: str,
    nodes: Sequence[GraphNode],
    edges: Sequence[GraphEdge],
    clusters: Sequence[SyndicateCluster] = (),
    utr_numbers: Sequence[str] = (),
    apk_hashes: Sequence[dict[str, str]] = (),
) -> dict[str, Any]:
    """Serialize case intelligence into a deterministic OASIS STIX 2.1 JSON bundle."""
    now_z = _iso_z()
    created_z = _iso_z(created_at_utc)
    is_demo = execution_mode == ExecutionMode.DEMO
    objects: list[dict[str, Any]] = []
    object_refs: list[str] = []
    node_to_stix: dict[str, str] = {}

    def _add(obj: dict[str, Any], *, ref_in_report: bool = True) -> str:
        objects.append(obj)
        oid = str(obj["id"])
        if ref_in_report and oid not in object_refs:
            object_refs.append(oid)
        return oid

    # Identity representing Investigating Unit.
    identity_id = _stix_id("identity", f"unit:{officer_unit}")
    _add(
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": identity_id,
            "created": created_z,
            "modified": now_z,
            "name": officer_unit,
            "identity_class": "organization",
            "sectors": ["government-national"],
        },
        ref_in_report=False,
    )

    # TLP marking definition for safe handling.
    base_labels = ["simulated-demo"] if is_demo else ["cybercrime-investigation"]

    # Map nodes -> STIX SDOs.
    for node in nodes:
        if node.label == NodeLabel.CASE:
            continue
        node_simulated = is_demo or node.provider_mode in {ProviderMode.MOCK, ProviderMode.DEMO_FIXTURE}
        labels = list(dict.fromkeys([*base_labels, *(["simulated-demo"] if node_simulated else [])]))

        if node.label == NodeLabel.APK:
            sha = str(node.properties.get("sha256", ""))
            hashes: dict[str, str] = {}
            if sha:
                hashes["SHA-256"] = sha
            for rec in apk_hashes:
                if rec.get("sha256") == sha:
                    if rec.get("md5"):
                        hashes["MD5"] = rec["md5"]
                    if rec.get("sha1"):
                        hashes["SHA-1"] = rec["sha1"]
            stix_obj: dict[str, Any] = {
                "type": "malware",
                "spec_version": "2.1",
                "id": _stix_id("malware", node.node_id),
                "created": created_z,
                "modified": now_z,
                "created_by_ref": identity_id,
                "name": str(node.properties.get("package_name", node.display_label)),
                "is_family": False,
                "malware_types": ["trojan"],
                "labels": labels,
                "x_adhiksha_simulated": node_simulated,
                "x_adhiksha_hashes": hashes,
            }
            node_to_stix[node.node_id] = _add(stix_obj)
            continue

        if node.label == NodeLabel.SYNDICATE_CLUSTER:
            stix_obj = {
                "type": "intrusion-set",
                "spec_version": "2.1",
                "id": _stix_id("intrusion-set", node.node_id),
                "created": created_z,
                "modified": now_z,
                "created_by_ref": identity_id,
                "name": str(node.properties.get("cluster_id", node.display_label)),
                "description": str(node.properties.get("label", "")),
                "labels": labels,
                "x_adhiksha_simulated": node_simulated,
                "x_adhiksha_case_count": int(node.properties.get("case_count", 0)),
            }
            node_to_stix[node.node_id] = _add(stix_obj)
            continue

        pattern, ext = _pattern_for_node(node)
        safe_name, _ = redact_secrets(node.display_label)
        stix_obj = {
            "type": "indicator",
            "spec_version": "2.1",
            "id": _stix_id("indicator", node.node_id),
            "created": created_z,
            "modified": now_z,
            "created_by_ref": identity_id,
            "name": safe_name[:120],
            "pattern": pattern,
            "pattern_type": "stix",
            "valid_from": created_z,
            "indicator_types": ["malicious-activity"],
            "labels": labels,
            "object_marking_refs": [_TLP_AMBER_STRICT_ID],
            "x_adhiksha_simulated": node_simulated,
            "x_adhiksha_provider_mode": node.provider_mode.value,
            **ext,
        }
        node_to_stix[node.node_id] = _add(stix_obj)

    # Include 12-digit UTR payment references as dedicated STIX indicators.
    for utr in sorted(set(utr_numbers)):
        safe_utr = _escape_stix_pattern(utr)
        _add(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": _stix_id("indicator", f"{IOCType.UTR_NUMBER.value}:{utr}"),
                "created": created_z,
                "modified": now_z,
                "created_by_ref": identity_id,
                "name": f"UTR:{utr}",
                "pattern": f"[x-adhiksha-utr:utr_number = '{safe_utr}']",
                "pattern_type": "stix",
                "valid_from": created_z,
                "indicator_types": ["malicious-activity"],
                "labels": base_labels,
                "x_adhiksha_simulated": is_demo,
                "x_adhiksha_node_type": "UTR_NUMBER",
            }
        )

    # Ensure clusters appear even if not present as GraphNode entries.
    for cl in clusters:
        syn_key = f"syn:{cl.cluster_id}"
        if syn_key not in node_to_stix:
            node_to_stix[syn_key] = _add(
                {
                    "type": "intrusion-set",
                    "spec_version": "2.1",
                    "id": _stix_id("intrusion-set", syn_key),
                    "created": _iso_z(cl.created_at_utc),
                    "modified": now_z,
                    "created_by_ref": identity_id,
                    "name": cl.cluster_id,
                    "description": cl.label,
                    "labels": base_labels,
                    "x_adhiksha_simulated": is_demo,
                    "x_adhiksha_case_count": cl.case_count,
                }
            )

    # Map graph edges -> STIX relationship SROs.
    for edge in edges:
        src_stix = node_to_stix.get(edge.source_id)
        dst_stix = node_to_stix.get(edge.target_id)
        if not src_stix or not dst_stix:
            continue
        rel_type = edge.label.value.lower().replace("_", "-")
        _add(
            {
                "type": "relationship",
                "spec_version": "2.1",
                "id": _stix_id("relationship", edge.edge_id),
                "created": created_z,
                "modified": now_z,
                "created_by_ref": identity_id,
                "relationship_type": rel_type,
                "source_ref": src_stix,
                "target_ref": dst_stix,
                "x_adhiksha_tool_call_id": edge.source_tool_call_id,
                "x_adhiksha_simulated": is_demo or edge.provider_mode in {ProviderMode.MOCK, ProviderMode.DEMO_FIXTURE},
            }
        )

    clean_summary, _ = redact_secrets(summary)
    _add(
        {
            "type": "report",
            "spec_version": "2.1",
            "id": _stix_id("report", f"case:{case_id}"),
            "created": created_z,
            "modified": now_z,
            "created_by_ref": identity_id,
            "name": f"ADHIKSHA Forensic Report — {case_id}: {case_title}",
            "description": clean_summary[:1000],
            "report_types": ["threat-report", "indicator"],
            "published": now_z,
            "labels": base_labels,
            "object_refs": object_refs or [identity_id],
            "x_adhiksha_case_id": case_id,
            "x_adhiksha_simulated": is_demo,
        },
        ref_in_report=False,
    )

    return {
        "type": "bundle",
        "id": _stix_id("bundle", f"case:{case_id}"),
        "objects": objects,
    }
