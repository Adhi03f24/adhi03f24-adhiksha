"""Deterministic 4-factor Weakest OPSEC Link scorer (plan.md Section 8.5)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Literal

from adhiksha.schemas.enums import ConfidenceLevel, EdgeLabel, NodeLabel
from adhiksha.schemas.graph import GraphEdge, GraphNode, OpsecLink

JurisdictionTier = Literal[
    "indian_domestic",
    "friendly_treaty",
    "offshore_bulletproof",
    "decentralized",
]

_CONFIDENCE_POINTS: dict[ConfidenceLevel, float] = {
    ConfidenceLevel.CONFIRMED: 100.0,
    ConfidenceLevel.HIGH: 80.0,
    ConfidenceLevel.MEDIUM: 50.0,
    ConfidenceLevel.UNVERIFIED: 20.0,
}

_JURISDICTION_POINTS: dict[JurisdictionTier, float] = {
    "indian_domestic": 100.0,
    "friendly_treaty": 70.0,
    "decentralized": 35.0,
    "offshore_bulletproof": 15.0,
}

_CONFIDENCE_ORDER = {
    ConfidenceLevel.UNVERIFIED: 0,
    ConfidenceLevel.MEDIUM: 1,
    ConfidenceLevel.HIGH: 2,
    ConfidenceLevel.CONFIRMED: 3,
}


def _classify_jurisdiction(node: GraphNode) -> JurisdictionTier:
    props = node.properties
    if node.label in {NodeLabel.BANK_ACCOUNT, NodeLabel.UPI_ID}:
        return "indian_domestic"
    if node.label == NodeLabel.PHONE_NUMBER:
        cc = str(props.get("country_code", ""))
        e164 = str(props.get("e164", ""))
        if cc == "+91" or e164.startswith("+91"):
            return "indian_domestic"
        return "friendly_treaty"
    if node.label == NodeLabel.CRYPTO_WALLET:
        return "decentralized"
    if node.label == NodeLabel.IP:
        if bool(props.get("is_bulletproof_risk_tag", False)):
            return "offshore_bulletproof"
        if str(props.get("country_code", "")).upper() == "IN":
            return "indian_domestic"
        return "friendly_treaty"
    if node.label == NodeLabel.DOMAIN:
        if str(props.get("registrant_country", "")).upper() == "IN":
            return "indian_domestic"
        return "friendly_treaty"
    return "friendly_treaty"


def _uniqueness_score(node: GraphNode) -> float:
    props = node.properties
    if node.label == NodeLabel.BANK_ACCOUNT:
        return 100.0
    if node.label == NodeLabel.SIGNING_CERT:
        return 15.0 if bool(props.get("is_debug_cert", False)) else 100.0
    if node.label == NodeLabel.TELEGRAM_BOT:
        return 100.0
    if node.label == NodeLabel.ALIAS:
        src_type = str(props.get("source_type", ""))
        if src_type in {"dev_path", "github", "paste", "whois"}:
            return 100.0
        if src_type in {"favicon_mmh3", "yara_kit", "tracker"}:
            return 75.0
        return 45.0
    if node.label in {NodeLabel.UPI_ID, NodeLabel.PHONE_NUMBER, NodeLabel.FIREBASE_DB}:
        return 75.0
    if node.label == NodeLabel.IP:
        return 15.0 if bool(props.get("is_cloud_or_cdn", False)) else 75.0
    if node.label == NodeLabel.CRYPTO_WALLET:
        return 75.0 if props.get("exchange_tag") else 45.0
    if node.label in {NodeLabel.DOMAIN, NodeLabel.SSL_CERT, NodeLabel.URL}:
        return 45.0
    return 45.0


def _build_rationale(
    node: GraphNode,
    jurisdiction: JurisdictionTier,
    uniqueness: float,
    linked_case_count: int,
    confidence: ConfidenceLevel,
) -> str:
    if node.label == NodeLabel.BANK_ACCOUNT:
        layer = node.properties.get("mule_layer")
        layer_txt = f"Layer-{layer} " if layer else ""
        return (
            f"Indian domestic {layer_txt}bank account ({node.properties.get('ifsc', 'IFSC')}) "
            f"requires KYC under Section 94 BNSS and links {linked_case_count} case(s)."
        )
    if node.label == NodeLabel.UPI_ID:
        return (
            f"Domestic UPI handle ({node.display_label}) ties directly to a bank-verified "
            f"account under Section 94 BNSS ({linked_case_count} linked case(s))."
        )
    if node.label == NodeLabel.PHONE_NUMBER:
        return (
            f"Subscriber number ({node.display_label}) yields TSP KYC/CDR/IPDR records "
            f"across {linked_case_count} linked case(s)."
        )
    if node.label == NodeLabel.TELEGRAM_BOT:
        return (
            f"Reused Telegram bot credential hash (masked: {node.display_label}) spans "
            f"{linked_case_count} case(s); bot token creator metadata aids attribution."
        )
    if node.label == NodeLabel.FIREBASE_DB:
        return (
            f"Shared Firebase project ({node.display_label}) across {linked_case_count} case(s) "
            f"exposes cloud console billing/project owner records via legal request."
        )
    if node.label == NodeLabel.SIGNING_CERT:
        return (
            f"Private APK signing certificate reused across {linked_case_count} case(s); "
            f"strong cryptographic attribution link (uniqueness={uniqueness:.0f})."
        )
    if node.label == NodeLabel.ALIAS:
        return (
            f"Operational artifact ({node.properties.get('source_type', 'alias')}: {node.display_label}) "
            f"exposes builder/operator handle across {linked_case_count} case(s)."
        )
    return (
        f"{node.label.value} ({node.display_label}) scored in {jurisdiction} tier with "
        f"uniqueness={uniqueness:.0f}, {linked_case_count} case(s), confidence={confidence.value}."
    )


def score_weakest_opsec_links(
    nodes: Sequence[GraphNode],
    edges: Sequence[GraphEdge],
    *,
    excluded_supernodes: Sequence[str] = (),
    node_case_map: dict[str, set[str]] | None = None,
    limit: int = 10,
) -> list[OpsecLink]:
    """Rank candidate nodes by unmaskability using the exact 4-factor plan.md Section 8.5 formula.

    OpsecScore(n) = 0.40 * J(n) + 0.30 * U(n) + 0.20 * C(n) + 0.10 * A(n)
    """
    excluded = set(excluded_supernodes)

    # Gather best confidence & citing tool_call_ids per node from incident edges.
    best_conf: dict[str, ConfidenceLevel] = {}
    tool_ids: dict[str, set[str]] = {}
    for edge in edges:
        if edge.label == EdgeLabel.LINKED_TO_CASE:
            continue
        for nid in (edge.source_id, edge.target_id):
            cur = best_conf.get(nid)
            if cur is None or _CONFIDENCE_ORDER[edge.confidence] > _CONFIDENCE_ORDER[cur]:
                best_conf[nid] = edge.confidence
            if edge.source_tool_call_id:
                tool_ids.setdefault(nid, set()).add(edge.source_tool_call_id)

    scored: list[tuple[tuple[float, int, float, str], OpsecLink]] = []
    for node in nodes:
        if node.label in {NodeLabel.CASE, NodeLabel.SYNDICATE_CLUSTER, NodeLabel.APK}:
            continue
        if node.node_id in excluded:
            continue
        if node.label == NodeLabel.IP and bool(node.properties.get("is_cloud_or_cdn", False)):
            continue
        if node.label == NodeLabel.SIGNING_CERT and bool(node.properties.get("is_debug_cert", False)):
            continue

        cases = node_case_map.get(node.node_id) if node_case_map is not None else None
        linked_count = len(cases) if cases is not None else len(set(node.case_ids))
        if linked_count == 0:
            continue

        jurisdiction = _classify_jurisdiction(node)
        j_score = _JURISDICTION_POINTS[jurisdiction]
        u_score = _uniqueness_score(node)
        c_score = min(100.0, 40.0 + 20.0 * linked_count)
        conf = best_conf.get(node.node_id, ConfidenceLevel.MEDIUM)
        a_score = _CONFIDENCE_POINTS[conf]

        total = round(0.40 * j_score + 0.30 * u_score + 0.20 * c_score + 0.10 * a_score, 2)
        link = OpsecLink(
            node_id=node.node_id,
            node_type=node.label.value,
            display_label=node.display_label,
            opsec_score=total,
            jurisdiction_tier=jurisdiction,
            uniqueness_score=u_score,
            linked_case_count=linked_count,
            rationale=_build_rationale(node, jurisdiction, u_score, linked_count, conf),
            evidence_tool_call_ids=sorted(tool_ids.get(node.node_id, set())),
        )
        sort_key = (-total, -linked_count, -u_score, node.node_id)
        scored.append((sort_key, link))

    scored.sort(key=lambda item: item[0])
    return [item[1] for item in scored[:limit]]
