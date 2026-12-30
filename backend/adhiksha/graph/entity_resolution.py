"""Canonical entity resolution for all 15 node labels and 7 edge labels (plan.md Section 8)."""

from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import re
from collections.abc import Sequence
from pathlib import PureWindowsPath
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import tldextract

from adhiksha.schemas.analysis import APKAnalysisResult, OSINTPivotResult, WebAnalysisResult
from adhiksha.schemas.artifacts import IOCRecord
from adhiksha.schemas.enums import (
    ConfidenceLevel,
    CrimeCategory,
    EdgeLabel,
    ExecutionMode,
    IOCType,
    NodeLabel,
    ProviderMode,
)
from adhiksha.schemas.graph import GraphEdge, GraphNode
from adhiksha.security.secret_redactor import hash_secret, mask_telegram_token

# Strict offline PSL extractor — zero outbound HTTP calls inside air-gapped environments.
_OFFLINE_TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

_KNOWN_CDN_ORGS = (
    "cloudflare",
    "akamai",
    "fastly",
    "google frontend",
    "google llc",
    "amazon cloudfront",
    "cloudfront",
    "jsdelivr",
    "stackpath",
    "imperva",
    "incapsula",
)

# Known empty/blank favicon mmh3 hashes (never use for clustering).
EXCLUDED_FAVICON_MMH3 = frozenset({"0", ""})

_FIREBASE_PROJECT_RE = re.compile(
    r"^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:-default-rtdb\.invalid|\.(?:firebaseio\.com|firebasedatabase\.app))",
    re.IGNORECASE,
)

# Strict 7-edge ontology rules from plan.md Section 8.4.
_COMMUNICATES_SRC = frozenset({NodeLabel.APK, NodeLabel.URL})
_COMMUNICATES_DST = frozenset(
    {NodeLabel.URL, NodeLabel.DOMAIN, NodeLabel.IP, NodeLabel.FIREBASE_DB, NodeLabel.TELEGRAM_BOT}
)
_SHARES_INFRA_SRC = frozenset(
    {
        NodeLabel.URL,
        NodeLabel.DOMAIN,
        NodeLabel.IP,
        NodeLabel.APK,
        NodeLabel.PHONE_NUMBER,
        NodeLabel.FIREBASE_DB,
    }
)
_SHARES_INFRA_DST = frozenset(
    {
        NodeLabel.SSL_CERT,
        NodeLabel.ALIAS,
        NodeLabel.TELEGRAM_BOT,
        NodeLabel.UPI_ID,
        NodeLabel.URL,
        NodeLabel.FIREBASE_DB,
    }
)
_TRANSFERS_SRC = frozenset({NodeLabel.UPI_ID, NodeLabel.BANK_ACCOUNT, NodeLabel.CRYPTO_WALLET})
_TRANSFERS_DST = frozenset({NodeLabel.BANK_ACCOUNT, NodeLabel.CRYPTO_WALLET})

BASE_CLUSTER_WEIGHTS: dict[NodeLabel, float] = {
    NodeLabel.SIGNING_CERT: 1.00,
    NodeLabel.TELEGRAM_BOT: 0.95,
    NodeLabel.APK: 0.95,
    NodeLabel.FIREBASE_DB: 0.90,
    NodeLabel.BANK_ACCOUNT: 0.85,
    NodeLabel.UPI_ID: 0.85,
    NodeLabel.CRYPTO_WALLET: 0.85,
    NodeLabel.SSL_CERT: 0.85,
    NodeLabel.URL: 0.80,
    NodeLabel.PHONE_NUMBER: 0.80,
    NodeLabel.ALIAS: 0.75,
    NodeLabel.DOMAIN: 0.70,
    NodeLabel.IP: 0.70,
}

# Neo4j schema constraints & indexes matching plan.md Section 8.3.
NEO4J_CONSTRAINTS: tuple[str, ...] = tuple(
    f"CREATE CONSTRAINT uniq_{label.value}_id IF NOT EXISTS "
    f"FOR (n:{label.value}) REQUIRE n.node_id IS UNIQUE"
    for label in NodeLabel
)
NEO4J_INDEXES: tuple[str, ...] = (
    "CREATE INDEX idx_case_case_id IF NOT EXISTS FOR (n:Case) ON (n.case_id)",
    "CREATE INDEX idx_domain_etld1 IF NOT EXISTS FOR (n:Domain) ON (n.etld_plus_one)",
    "CREATE INDEX idx_ip_asn IF NOT EXISTS FOR (n:IP) ON (n.asn)",
    "CREATE INDEX idx_url_favicon IF NOT EXISTS FOR (n:URL) ON (n.favicon_mmh3)",
)


def is_valid_edge_pair(
    source_label: NodeLabel,
    edge_label: EdgeLabel,
    target_label: NodeLabel,
) -> bool:
    """Validate an edge against plan.md Section 8.4 allowed (Source -> Target) pairs."""
    if edge_label == EdgeLabel.CONTAINS_IOC:
        return source_label == NodeLabel.CASE and target_label not in {
            NodeLabel.CASE,
            NodeLabel.SYNDICATE_CLUSTER,
        }
    if edge_label == EdgeLabel.SIGNED_BY:
        return source_label == NodeLabel.APK and target_label == NodeLabel.SIGNING_CERT
    if edge_label == EdgeLabel.COMMUNICATES_WITH:
        return source_label in _COMMUNICATES_SRC and target_label in _COMMUNICATES_DST
    if edge_label == EdgeLabel.HOSTED_ON:
        return (
            (source_label == NodeLabel.URL and target_label == NodeLabel.DOMAIN)
            or (source_label == NodeLabel.DOMAIN and target_label == NodeLabel.IP)
        )
    if edge_label == EdgeLabel.SHARES_INFRA:
        return source_label in _SHARES_INFRA_SRC and target_label in _SHARES_INFRA_DST
    if edge_label == EdgeLabel.TRANSFERS_TO:
        return source_label in _TRANSFERS_SRC and target_label in _TRANSFERS_DST
    if edge_label == EdgeLabel.LINKED_TO_CASE:
        return source_label == NodeLabel.CASE and target_label in {
            NodeLabel.SYNDICATE_CLUSTER,
            NodeLabel.CASE,
        }
    return False


def is_cdn_org(as_org: str | None) -> bool:
    if not as_org:
        return False
    lowered = as_org.lower()
    return any(marker in lowered for marker in _KNOWN_CDN_ORGS)


def normalize_phone_e164(raw: str) -> tuple[str, str]:
    """Normalize phone number to E.164 (defaulting 10-digit Indian mobile numbers to +91)."""
    digits = re.sub(r"[^\d+]", "", raw.strip())
    if digits.startswith("+"):
        normalized = f"+{re.sub(r'[^0-9]', '', digits[1:])}"
    else:
        only_digits = re.sub(r"\D", "", digits)
        if len(only_digits) == 10 and only_digits[0] in "6789":
            normalized = f"+91{only_digits}"
        elif len(only_digits) == 11 and only_digits.startswith("0") and only_digits[1] in "6789":
            normalized = f"+91{only_digits[1:]}"
        elif len(only_digits) == 12 and only_digits.startswith("91"):
            normalized = f"+{only_digits}"
        else:
            normalized = f"+{only_digits}"
    cc = "+91" if normalized.startswith("+91") else normalized[:4]
    return normalized, cc


def normalize_upi_vpa(raw: str) -> tuple[str, str]:
    vpa = raw.strip().lower()
    if "@" not in vpa:
        raise ValueError(f"Invalid UPI VPA: {raw}")
    _, psp = vpa.split("@", 1)
    return vpa, psp


def normalize_domain_and_etld1(raw: str) -> tuple[str, str]:
    cleaned = raw.strip().lower().rstrip(".")
    if "://" in cleaned:
        cleaned = (urlsplit(cleaned).hostname or cleaned).lower().rstrip(".")
    # Preserve .invalid / internal demo hostnames cleanly without punycode errors.
    try:
        ascii_fqdn = cleaned.encode("idna").decode("ascii")
    except UnicodeError:
        ascii_fqdn = cleaned
    if ascii_fqdn.endswith(".invalid"):
        parts = ascii_fqdn.split(".")
        etld1 = ".".join(parts[-2:]) if len(parts) >= 2 else ascii_fqdn
        return ascii_fqdn, etld1
    ext = _OFFLINE_TLD_EXTRACT(ascii_fqdn)
    etld1 = f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else ascii_fqdn
    return ascii_fqdn, etld1


def normalize_url_canonical(raw: str) -> tuple[str, str, str]:
    parts = urlsplit(raw.strip())
    scheme = (parts.scheme or "http").lower()
    host = (parts.hostname or "").lower().rstrip(".")
    with contextlib.suppress(UnicodeError):
        host = host.encode("idna").decode("ascii")
    port = parts.port
    default_port = 443 if scheme == "https" else 80
    netloc = f"{host}:{port}" if port and port != default_port else host
    path = parts.path or "/"
    norm = urlunsplit((scheme, netloc, path, parts.query, ""))
    return norm, host, scheme


def normalize_ip_canonical(raw: str) -> tuple[str, int]:
    addr = ipaddress.ip_address(raw.strip().split("%")[0])
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return str(addr), addr.version


def normalize_firebase_project_id(raw_url_or_host: str) -> tuple[str, str]:
    text = raw_url_or_host.strip()
    host = (urlsplit(text).hostname or text).lower() if "://" in text else text.lower()
    match = _FIREBASE_PROJECT_RE.match(host)
    project_id = match.group(1).lower() if match else host.split(".")[0].lower()
    url = text if text.startswith("http") else f"https://{host}"
    return project_id, url


def normalize_bank_account_key(raw: str) -> tuple[str, str, str]:
    """Accept 'IFSC:ACCT_OR_HASH' and return (canonical_account_key, ifsc_upper, acct_token)."""
    cleaned = raw.strip()
    if ":" in cleaned:
        ifsc_part, acct_part = cleaned.split(":", 1)
    else:
        ifsc_part, acct_part = "UNKNOWN", cleaned
    ifsc = ifsc_part.strip().upper()
    acct = acct_part.strip().upper()
    return f"{ifsc}:{acct}", ifsc, acct


def normalize_crypto_wallet(chain: str, address: str) -> tuple[str, str]:
    norm_chain = chain.strip().lower()
    addr = address.strip()
    if norm_chain == "eth" or norm_chain == "btc" and addr.lower().startswith("bc1"):
        addr = addr.lower()
    return norm_chain, addr


def normalize_dev_path_alias(raw_path: str) -> str:
    """Extract stable developer alias handle from a Windows/POSIX build path."""
    cleaned = raw_path.strip()
    if "\\" in cleaned or re.match(r"^[A-Za-z]:", cleaned):
        parts = PureWindowsPath(cleaned).parts
        for idx, part in enumerate(parts):
            if part.lower() == "users" and idx + 1 < len(parts):
                return parts[idx + 1].lower()
    posix_parts = [p for p in cleaned.split("/") if p]
    for idx, part in enumerate(posix_parts):
        if part.lower() in {"users", "home"} and idx + 1 < len(posix_parts):
            return posix_parts[idx + 1].lower()
    return cleaned.lower()


def is_excluded_favicon_mmh3(mmh3_value: str | None) -> bool:
    if mmh3_value is None:
        return True
    return str(mmh3_value).strip() in EXCLUDED_FAVICON_MMH3


# ---------------------------------------------------------------------------
# Canonical Node ID & Edge ID Constructors (plan.md Sections 8.3 & 8.4)
# ---------------------------------------------------------------------------

def make_edge_id(source_id: str, label: EdgeLabel, target_id: str, discriminator: str = "") -> str:
    digest = hashlib.sha256(f"{source_id}|{label.value}|{target_id}|{discriminator}".encode()).hexdigest()
    return f"edge:{digest[:16]}"


def make_case_node(
    *,
    case_id: str,
    crime_category: CrimeCategory,
    status: str,
    created_at_utc: str,
    execution_mode: ExecutionMode,
    summary: str = "",
    reported_loss_inr: int | None = None,
    provider_mode: ProviderMode = ProviderMode.LIVE,
) -> GraphNode:
    props: dict[str, Any] = {
        "case_id": case_id,
        "crime_category": crime_category.value,
        "status": status,
        "created_at_utc": created_at_utc,
        "execution_mode": execution_mode.value,
    }
    if summary:
        props["summary"] = summary[:400]
    if reported_loss_inr is not None:
        props["reported_loss_inr"] = reported_loss_inr
    return GraphNode(
        node_id=f"case:{case_id}",
        label=NodeLabel.CASE,
        display_label=case_id,
        properties=props,
        case_ids=[case_id],
        provider_mode=provider_mode,
    )


def make_ioc_node(
    ioc_type: IOCType,
    value: str,
    *,
    case_id: str,
    display_value: str | None = None,
    provider_mode: ProviderMode = ProviderMode.LIVE,
    metadata: dict[str, Any] | None = None,
) -> GraphNode | None:
    """Resolve an IOCRecord type/value into its canonical ontology GraphNode."""
    meta = dict(metadata or {})

    if ioc_type == IOCType.APK_SHA256:
        sha = value.strip().lower()
        return GraphNode(
            node_id=f"apk:{sha}",
            label=NodeLabel.APK,
            display_label=display_value or f"APK:{sha[:10]}",
            properties={"sha256": sha, "package_name": meta.get("package_name", "unknown"), "risk_score": int(meta.get("risk_score", 0)), **meta},
            case_ids=[case_id],
            provider_mode=provider_mode,
        )

    if ioc_type == IOCType.SIGNING_CERT_SHA256:
        sha = value.strip().lower()
        issuer = str(meta.get("issuer", ""))
        subject = str(meta.get("subject", ""))
        is_debug = bool(meta.get("is_debug_cert", False)) or "androiddebugkey" in subject.lower() or "android debug" in issuer.lower()
        return GraphNode(
            node_id=f"scert:{sha}",
            label=NodeLabel.SIGNING_CERT,
            display_label=display_value or f"SignCert:{sha[:10]}",
            properties={"sha256": sha, "issuer": issuer, "subject": subject, "is_debug_cert": is_debug, **meta},
            case_ids=[case_id],
            provider_mode=provider_mode,
        )

    if ioc_type == IOCType.SSL_CERT_SHA256:
        sha = value.strip().lower()
        return GraphNode(
            node_id=f"ssl:{sha}",
            label=NodeLabel.SSL_CERT,
            display_label=display_value or f"SSL:{sha[:10]}",
            properties={"sha256": sha, "issuer": meta.get("issuer", ""), "subject": meta.get("subject", ""), **meta},
            case_ids=[case_id],
            provider_mode=provider_mode,
        )

    if ioc_type == IOCType.URL:
        norm_url, host, scheme = normalize_url_canonical(value)
        url_hash = hashlib.sha256(norm_url.encode()).hexdigest()
        return GraphNode(
            node_id=f"url:{url_hash}",
            label=NodeLabel.URL,
            display_label=display_value or norm_url,
            properties={"normalized_url": norm_url, "domain": host, "scheme": scheme, **meta},
            case_ids=[case_id],
            provider_mode=provider_mode,
        )

    if ioc_type == IOCType.DOMAIN:
        fqdn, etld1 = normalize_domain_and_etld1(value)
        return GraphNode(
            node_id=f"dom:{etld1}",
            label=NodeLabel.DOMAIN,
            display_label=display_value or etld1,
            properties={"fqdn": fqdn, "etld_plus_one": etld1, **meta},
            case_ids=[case_id],
            provider_mode=provider_mode,
        )

    if ioc_type == IOCType.IP:
        canon_ip, ver = normalize_ip_canonical(value)
        as_org = str(meta.get("as_org", ""))
        is_cdn = bool(meta.get("is_cloud_or_cdn", False)) or is_cdn_org(as_org)
        return GraphNode(
            node_id=f"ip:{canon_ip}",
            label=NodeLabel.IP,
            display_label=display_value or canon_ip,
            properties={"ip": canon_ip, "ip_version": ver, **meta, "is_cloud_or_cdn": is_cdn},
            case_ids=[case_id],
            provider_mode=provider_mode,
        )

    if ioc_type == IOCType.FIREBASE_DB:
        project_id, url = normalize_firebase_project_id(value)
        return GraphNode(
            node_id=f"fb:{project_id}",
            label=NodeLabel.FIREBASE_DB,
            display_label=display_value or project_id,
            properties={"project_id": project_id, "url": url, **meta},
            case_ids=[case_id],
            provider_mode=provider_mode,
        )

    if ioc_type == IOCType.TELEGRAM_BOT_HASH:
        val = value.strip()
        # Never store raw bot token even if a caller accidentally passes one.
        if ":" in val and re.match(r"^(?:bot)?\d{6,12}:", val):
            masked, token_hash = mask_telegram_token(val)
        else:
            token_hash = val.lower()
            masked = display_value or f"bot***[sha256:{token_hash[:10]}]"
        safe_meta = {k: v for k, v in meta.items() if "raw_token" not in k.lower()}
        return GraphNode(
            node_id=f"tgbot:{token_hash}",
            label=NodeLabel.TELEGRAM_BOT,
            display_label=masked,
            properties={"token_sha256": token_hash, "masked_token": masked, **safe_meta},
            case_ids=[case_id],
            provider_mode=provider_mode,
        )

    if ioc_type == IOCType.PHONE:
        e164, cc = normalize_phone_e164(value)
        return GraphNode(
            node_id=f"tel:{e164}",
            label=NodeLabel.PHONE_NUMBER,
            display_label=display_value or e164,
            properties={"e164": e164, "country_code": cc, **meta},
            case_ids=[case_id],
            provider_mode=provider_mode,
        )

    if ioc_type == IOCType.UPI_ID:
        vpa, psp = normalize_upi_vpa(value)
        return GraphNode(
            node_id=f"upi:{vpa}",
            label=NodeLabel.UPI_ID,
            display_label=display_value or vpa,
            properties={"vpa": vpa, "psp_handle": psp, "kyc_status": meta.get("kyc_status", "requires_sec_94_bnss"), **meta},
            case_ids=[case_id],
            provider_mode=provider_mode,
        )

    if ioc_type == IOCType.BANK_ACCOUNT:
        acct_key, ifsc, acct_tok = normalize_bank_account_key(value)
        return GraphNode(
            node_id=f"bank:{acct_key}",
            label=NodeLabel.BANK_ACCOUNT,
            display_label=display_value or acct_key,
            properties={
                "account_key": acct_key,
                "ifsc": ifsc,
                "bank_name": meta.get("bank_name", "Unknown Bank"),
                "account_masked": meta.get("account_masked", acct_tok),
                "kyc_status": meta.get("kyc_status", "requires_sec_94_bnss"),
                **meta,
            },
            case_ids=[case_id],
            provider_mode=provider_mode,
        )

    if ioc_type in {IOCType.CRYPTO_BTC, IOCType.CRYPTO_ETH, IOCType.CRYPTO_TRC20}:
        chain = ioc_type.value.replace("crypto_", "")
        norm_chain, norm_addr = normalize_crypto_wallet(chain, value)
        return GraphNode(
            node_id=f"crypto:{norm_chain}:{norm_addr}",
            label=NodeLabel.CRYPTO_WALLET,
            display_label=display_value or norm_addr,
            properties={"chain": norm_chain, "address": norm_addr, **meta},
            case_ids=[case_id],
            provider_mode=provider_mode,
        )

    if ioc_type == IOCType.DEV_BUILD_PATH:
        handle = normalize_dev_path_alias(value)
        return GraphNode(
            node_id=f"alias:dev_path:{handle}",
            label=NodeLabel.ALIAS,
            display_label=display_value or f"dev:{handle}",
            properties={"handle": handle, "source_type": "dev_path", "raw_ref_sha256": hash_secret(value), **meta},
            case_ids=[case_id],
            provider_mode=provider_mode,
        )

    if ioc_type == IOCType.ANALYTICS_ID:
        handle = value.strip().lower()
        return GraphNode(
            node_id=f"alias:tracker:{handle}",
            label=NodeLabel.ALIAS,
            display_label=display_value or value.strip().upper(),
            properties={"handle": handle, "source_type": "tracker", "raw_ref_sha256": hash_secret(value), **meta},
            case_ids=[case_id],
            provider_mode=provider_mode,
        )

    if ioc_type == IOCType.ALIAS:
        ns = str(meta.get("source_type", "github")).lower()
        handle = value.strip().lower()
        return GraphNode(
            node_id=f"alias:{ns}:{handle}",
            label=NodeLabel.ALIAS,
            display_label=display_value or handle,
            properties={"handle": handle, "source_type": ns, "raw_ref_sha256": hash_secret(value), **meta},
            case_ids=[case_id],
            provider_mode=provider_mode,
        )

    if ioc_type == IOCType.EMAIL:
        handle = value.strip().lower()
        return GraphNode(
            node_id=f"alias:whois:{handle}",
            label=NodeLabel.ALIAS,
            display_label=display_value or handle,
            properties={"handle": handle, "source_type": "whois", "raw_ref_sha256": hash_secret(value), **meta},
            case_ids=[case_id],
            provider_mode=provider_mode,
        )

    if ioc_type == IOCType.FAVICON_MMH3:
        mmh3_val = str(value).strip()
        if is_excluded_favicon_mmh3(mmh3_val):
            return None
        return GraphNode(
            node_id=f"alias:favicon:{mmh3_val}",
            label=NodeLabel.ALIAS,
            display_label=f"favicon:{mmh3_val}",
            properties={"handle": mmh3_val, "source_type": "favicon_mmh3", "raw_ref_sha256": hash_secret(mmh3_val), **meta},
            case_ids=[case_id],
            provider_mode=provider_mode,
        )

    if ioc_type == IOCType.YARA_KIT_HASH:
        kit_hash = value.strip().lower()
        return GraphNode(
            node_id=f"alias:yara_kit:{kit_hash}",
            label=NodeLabel.ALIAS,
            display_label=f"yara:{kit_hash[:10]}",
            properties={"handle": kit_hash, "source_type": "yara_kit", "raw_ref_sha256": kit_hash, **meta},
            case_ids=[case_id],
            provider_mode=provider_mode,
        )

    # UTR_NUMBER & TELEGRAM_CHAT_ID attach cleanly as metadata/context rather than extra node labels.
    return None


def make_edge(
    source_id: str,
    source_label: NodeLabel,
    target_id: str,
    target_label: NodeLabel,
    edge_label: EdgeLabel,
    *,
    weight: float = 0.0,
    confidence: ConfidenceLevel = ConfidenceLevel.HIGH,
    source_tool_call_id: str = "",
    provider_mode: ProviderMode = ProviderMode.LIVE,
    discriminator: str = "",
    properties: dict[str, Any] | None = None,
) -> GraphEdge:
    if not is_valid_edge_pair(source_label, edge_label, target_label):
        raise ValueError(
            f"Invalid ontology edge: ({source_label.value})-[{edge_label.value}]->({target_label.value})"
        )
    return GraphEdge(
        edge_id=make_edge_id(source_id, edge_label, target_id, discriminator),
        source_id=source_id,
        target_id=target_id,
        label=edge_label,
        weight=weight,
        confidence=confidence,
        source_tool_call_id=source_tool_call_id,
        provider_mode=provider_mode,
        properties=dict(properties or {}),
    )


def _node_from_endpoint_identifier(identifier: str, case_id: str, provider_mode: ProviderMode) -> GraphNode | None:
    """Resolve transfer endpoint identifier (UPI, IFSC:acct, or crypto wallet) to a GraphNode."""
    text = identifier.strip()
    if "@" in text:
        return make_ioc_node(IOCType.UPI_ID, text, case_id=case_id, provider_mode=provider_mode)
    if re.match(r"^[A-Z]{4}0[A-Z0-9]{6}:", text, re.IGNORECASE):
        return make_ioc_node(IOCType.BANK_ACCOUNT, text, case_id=case_id, provider_mode=provider_mode)
    if text.startswith("T") and len(text) >= 26:
        return make_ioc_node(IOCType.CRYPTO_TRC20, text, case_id=case_id, provider_mode=provider_mode)
    if text.startswith("0x") and len(text) == 42:
        return make_ioc_node(IOCType.CRYPTO_ETH, text, case_id=case_id, provider_mode=provider_mode)
    if text.startswith(("1", "3", "bc1")):
        return make_ioc_node(IOCType.CRYPTO_BTC, text, case_id=case_id, provider_mode=provider_mode)
    return None


def resolve_case_entities(
    *,
    case_id: str,
    crime_category: CrimeCategory,
    status: str,
    created_at_utc: str,
    execution_mode: ExecutionMode,
    summary: str = "",
    reported_loss_inr: int | None = None,
    iocs: Sequence[IOCRecord] = (),
    apk_results: Sequence[APKAnalysisResult] = (),
    web_results: Sequence[WebAnalysisResult] = (),
    osint_results: Sequence[OSINTPivotResult] = (),
) -> tuple[list[GraphNode], list[GraphEdge]]:
    """Convert structured case artifacts/IOCs/RE/OSINT results into canonical graph nodes & edges."""
    nodes: dict[str, GraphNode] = {}
    edges: dict[str, GraphEdge] = {}

    def add_node(node: GraphNode | None) -> GraphNode | None:
        if node is None:
            return None
        existing = nodes.get(node.node_id)
        if existing is None:
            nodes[node.node_id] = node
            return node
        # Inline lightweight merge preserving case_ids + non-empty properties.
        props = {**existing.properties, **{k: v for k, v in node.properties.items() if v not in (None, "", [])}}
        cases = sorted(set(existing.case_ids) | set(node.case_ids))
        nodes[node.node_id] = GraphNode(
            node_id=existing.node_id,
            label=existing.label,
            display_label=node.display_label or existing.display_label,
            properties=props,
            case_ids=cases,
            provider_mode=existing.provider_mode if existing.provider_mode == ProviderMode.LIVE else node.provider_mode,
        )
        return nodes[node.node_id]

    def add_edge(edge: GraphEdge) -> None:
        edges[edge.edge_id] = edge

    case_node = make_case_node(
        case_id=case_id,
        crime_category=crime_category,
        status=status,
        created_at_utc=created_at_utc,
        execution_mode=execution_mode,
        summary=summary,
        reported_loss_inr=reported_loss_inr,
        provider_mode=ProviderMode.DEMO_FIXTURE if execution_mode == ExecutionMode.DEMO else ProviderMode.LIVE,
    )
    add_node(case_node)

    # 1. Generic IOCs -> CONTAINS_IOC edges.
    utr_refs = [ioc.normalized_value for ioc in iocs if ioc.ioc_type == IOCType.UTR_NUMBER]
    if utr_refs:
        nodes[case_node.node_id].properties["utr_numbers"] = sorted(set(utr_refs))

    for ioc in iocs:
        node = add_node(
            make_ioc_node(
                ioc.ioc_type,
                ioc.normalized_value,
                case_id=case_id,
                display_value=ioc.display_value,
                provider_mode=ioc.provider_mode,
                metadata=ioc.metadata,
            )
        )
        if node is None:
            continue
        add_edge(
            make_edge(
                case_node.node_id,
                NodeLabel.CASE,
                node.node_id,
                node.label,
                EdgeLabel.CONTAINS_IOC,
                weight=0.0,
                confidence=ioc.confidence,
                source_tool_call_id=ioc.source_tool_call_id,
                provider_mode=ioc.provider_mode,
            )
        )
        if node.label == NodeLabel.URL:
            dom = add_node(
                make_ioc_node(
                    IOCType.DOMAIN,
                    str(node.properties["domain"]),
                    case_id=case_id,
                    provider_mode=ioc.provider_mode,
                )
            )
            if dom is not None:
                add_edge(
                    make_edge(
                        node.node_id,
                        NodeLabel.URL,
                        dom.node_id,
                        NodeLabel.DOMAIN,
                        EdgeLabel.HOSTED_ON,
                        weight=0.70,
                        confidence=ioc.confidence,
                        source_tool_call_id=ioc.source_tool_call_id,
                        provider_mode=ioc.provider_mode,
                        properties={"record_type": "URL_HOST", "is_cdn": False},
                    )
                )

    # 2. Structured APK Analysis links.
    pmode = ProviderMode.DEMO_FIXTURE if execution_mode == ExecutionMode.DEMO else ProviderMode.LIVE
    for apk in apk_results:
        tc_id = apk.tool_call_ids[0] if apk.tool_call_ids else ""
        apk_node = add_node(
            make_ioc_node(
                IOCType.APK_SHA256,
                apk.sha256,
                case_id=case_id,
                display_value=apk.package_name,
                provider_mode=pmode,
                metadata={
                    "package_name": apk.package_name,
                    "risk_score": apk.risk_score,
                    "version_name": apk.version_name,
                    "decompiler_used": apk.decompiler_used,
                    "code_fingerprint_sha256": apk.code_fingerprint_sha256,
                },
            )
        )
        if apk_node is None:
            continue
        add_edge(
            make_edge(
                case_node.node_id,
                NodeLabel.CASE,
                apk_node.node_id,
                NodeLabel.APK,
                EdgeLabel.CONTAINS_IOC,
                confidence=ConfidenceLevel.CONFIRMED,
                source_tool_call_id=tc_id,
                provider_mode=pmode,
            )
        )
        if apk.signing_cert_sha256:
            scert = add_node(
                make_ioc_node(
                    IOCType.SIGNING_CERT_SHA256,
                    apk.signing_cert_sha256,
                    case_id=case_id,
                    provider_mode=pmode,
                    metadata={
                        "issuer": apk.signing_cert_issuer or "",
                        "subject": apk.signing_cert_subject or "",
                        "sig_scheme": apk.signing_cert_scheme or "",
                        "serial_hex": apk.signing_cert_serial or "",
                        "valid_from": apk.signing_cert_valid_from,
                        "valid_to": apk.signing_cert_valid_to,
                    },
                )
            )
            if scert is not None:
                is_debug = bool(scert.properties.get("is_debug_cert", False))
                add_edge(
                    make_edge(
                        apk_node.node_id,
                        NodeLabel.APK,
                        scert.node_id,
                        NodeLabel.SIGNING_CERT,
                        EdgeLabel.SIGNED_BY,
                        weight=0.0 if is_debug else 1.0,
                        confidence=ConfidenceLevel.CONFIRMED,
                        source_tool_call_id=tc_id,
                        provider_mode=pmode,
                    )
                )
        for url_val in apk.hardcoded_urls:
            url_node = add_node(make_ioc_node(IOCType.URL, url_val, case_id=case_id, provider_mode=pmode))
            if url_node is not None:
                add_edge(
                    make_edge(
                        apk_node.node_id,
                        NodeLabel.APK,
                        url_node.node_id,
                        NodeLabel.URL,
                        EdgeLabel.COMMUNICATES_WITH,
                        weight=0.75,
                        confidence=ConfidenceLevel.CONFIRMED,
                        source_tool_call_id=tc_id,
                        provider_mode=pmode,
                        properties={"channel": "http"},
                    )
                )
        for fb_url in apk.firebase_urls:
            fb_node = add_node(make_ioc_node(IOCType.FIREBASE_DB, fb_url, case_id=case_id, provider_mode=pmode))
            if fb_node is not None:
                add_edge(
                    make_edge(
                        apk_node.node_id,
                        NodeLabel.APK,
                        fb_node.node_id,
                        NodeLabel.FIREBASE_DB,
                        EdgeLabel.COMMUNICATES_WITH,
                        weight=0.90,
                        confidence=ConfidenceLevel.CONFIRMED,
                        source_tool_call_id=tc_id,
                        provider_mode=pmode,
                        properties={"channel": "firebase"},
                    )
                )
        for tg in apk.telegram_bots_masked:
            token_hash = str(tg.get("token_sha256", "")).strip()
            if not token_hash:
                continue
            tg_node = add_node(
                make_ioc_node(
                    IOCType.TELEGRAM_BOT_HASH,
                    token_hash,
                    case_id=case_id,
                    display_value=str(tg.get("masked", "")),
                    provider_mode=pmode,
                    metadata={"chat_ids": list(tg.get("chat_ids", []))},
                )
            )
            if tg_node is not None:
                add_edge(
                    make_edge(
                        apk_node.node_id,
                        NodeLabel.APK,
                        tg_node.node_id,
                        NodeLabel.TELEGRAM_BOT,
                        EdgeLabel.COMMUNICATES_WITH,
                        weight=0.95,
                        confidence=ConfidenceLevel.CONFIRMED,
                        source_tool_call_id=tc_id,
                        provider_mode=pmode,
                        properties={"channel": "tg_api"},
                    )
                )
        for dev_path in apk.developer_build_paths:
            alias_node = add_node(make_ioc_node(IOCType.DEV_BUILD_PATH, dev_path, case_id=case_id, provider_mode=pmode))
            if alias_node is not None:
                add_edge(
                    make_edge(
                        apk_node.node_id,
                        NodeLabel.APK,
                        alias_node.node_id,
                        NodeLabel.ALIAS,
                        EdgeLabel.SHARES_INFRA,
                        weight=0.75,
                        confidence=ConfidenceLevel.HIGH,
                        source_tool_call_id=tc_id,
                        provider_mode=pmode,
                        discriminator="dev_path",
                        properties={"reason": "dev_path", "weight": 0.75},
                    )
                )

    # 3. Structured Web Detonation links.
    for web in web_results:
        tc_id = web.tool_call_ids[0] if web.tool_call_ids else ""
        web_node = add_node(
            make_ioc_node(
                IOCType.URL,
                web.final_url,
                case_id=case_id,
                provider_mode=pmode,
                metadata={
                    "http_status": web.http_status,
                    "favicon_mmh3": web.favicon_mmh3,
                    "page_title": web.page_title_sanitized,
                },
            )
        )
        if web_node is None:
            continue
        add_edge(
            make_edge(
                case_node.node_id,
                NodeLabel.CASE,
                web_node.node_id,
                NodeLabel.URL,
                EdgeLabel.CONTAINS_IOC,
                confidence=ConfidenceLevel.CONFIRMED,
                source_tool_call_id=tc_id,
                provider_mode=pmode,
            )
        )
        dom_node = add_node(
            make_ioc_node(IOCType.DOMAIN, str(web_node.properties["domain"]), case_id=case_id, provider_mode=pmode)
        )
        if dom_node is not None:
            add_edge(
                make_edge(
                    web_node.node_id,
                    NodeLabel.URL,
                    dom_node.node_id,
                    NodeLabel.DOMAIN,
                    EdgeLabel.HOSTED_ON,
                    weight=0.70,
                    confidence=ConfidenceLevel.CONFIRMED,
                    source_tool_call_id=tc_id,
                    provider_mode=pmode,
                    properties={"record_type": "URL_HOST", "is_cdn": False},
                )
            )
        if web.favicon_mmh3 and not is_excluded_favicon_mmh3(web.favicon_mmh3):
            fav_node = add_node(
                make_ioc_node(IOCType.FAVICON_MMH3, web.favicon_mmh3, case_id=case_id, provider_mode=pmode)
            )
            if fav_node is not None:
                add_edge(
                    make_edge(
                        web_node.node_id,
                        NodeLabel.URL,
                        fav_node.node_id,
                        NodeLabel.ALIAS,
                        EdgeLabel.SHARES_INFRA,
                        weight=0.80,
                        confidence=ConfidenceLevel.HIGH,
                        source_tool_call_id=tc_id,
                        provider_mode=pmode,
                        discriminator="favicon_mmh3",
                        properties={"reason": "favicon_mmh3", "weight": 0.80},
                    )
                )
        for tracker in web.tracker_ids:
            tr_node = add_node(make_ioc_node(IOCType.ANALYTICS_ID, tracker, case_id=case_id, provider_mode=pmode))
            if tr_node is not None:
                add_edge(
                    make_edge(
                        web_node.node_id,
                        NodeLabel.URL,
                        tr_node.node_id,
                        NodeLabel.ALIAS,
                        EdgeLabel.SHARES_INFRA,
                        weight=0.75,
                        confidence=ConfidenceLevel.HIGH,
                        source_tool_call_id=tc_id,
                        provider_mode=pmode,
                        discriminator="analytics_id",
                        properties={"reason": "analytics_id", "weight": 0.75},
                    )
                )
        if web.tls_cert and web.tls_cert.get("sha256_fingerprint"):
            ssl_node = add_node(
                make_ioc_node(
                    IOCType.SSL_CERT_SHA256,
                    str(web.tls_cert["sha256_fingerprint"]),
                    case_id=case_id,
                    provider_mode=pmode,
                    metadata={
                        "issuer": web.tls_cert.get("issuer", ""),
                        "subject": web.tls_cert.get("subject", ""),
                        "san_list": list(web.tls_cert.get("san_list", [])),
                    },
                )
            )
            if ssl_node is not None:
                add_edge(
                    make_edge(
                        web_node.node_id,
                        NodeLabel.URL,
                        ssl_node.node_id,
                        NodeLabel.SSL_CERT,
                        EdgeLabel.SHARES_INFRA,
                        weight=0.85,
                        confidence=ConfidenceLevel.CONFIRMED,
                        source_tool_call_id=tc_id,
                        provider_mode=pmode,
                        discriminator="ssl_cert",
                        properties={"reason": "ssl_cert", "weight": 0.85},
                    )
                )

    # 4. OSINT infra_edges (DNS, Shodan, money-trail TRANSFERS_TO, etc.).
    for pivot in osint_results:
        for raw_edge in pivot.infra_edges:
            etype_str = str(raw_edge.get("edge_type", "")).upper()
            src_type = str(raw_edge.get("source_type", "")).lower()
            src_val = str(raw_edge.get("source_value", "")).strip()
            dst_type = str(raw_edge.get("target_type", "")).lower()
            dst_val = str(raw_edge.get("target_value", "")).strip()
            if not src_val or not dst_val or etype_str not in EdgeLabel._value2member_map_:
                continue
            edge_label = EdgeLabel(etype_str)
            src_node = (
                add_node(
                    make_ioc_node(
                        IOCType(src_type),
                        src_val,
                        case_id=case_id,
                        provider_mode=pivot.provider_mode,
                        metadata=dict(raw_edge.get("source_metadata", {})),
                    )
                )
                if src_type in IOCType._value2member_map_
                else add_node(_node_from_endpoint_identifier(src_val, case_id, pivot.provider_mode))
            )
            dst_node = (
                add_node(
                    make_ioc_node(
                        IOCType(dst_type),
                        dst_val,
                        case_id=case_id,
                        provider_mode=pivot.provider_mode,
                        metadata=dict(raw_edge.get("target_metadata", {})),
                    )
                )
                if dst_type in IOCType._value2member_map_
                else add_node(_node_from_endpoint_identifier(dst_val, case_id, pivot.provider_mode))
            )
            if src_node is None or dst_node is None:
                continue
            if not is_valid_edge_pair(src_node.label, edge_label, dst_node.label):
                continue
            props = dict(raw_edge.get("properties", {}))
            if edge_label == EdgeLabel.HOSTED_ON and dst_node.label == NodeLabel.IP:
                is_cdn = bool(dst_node.properties.get("is_cloud_or_cdn", False))
                props["is_cdn"] = is_cdn
                weight = 0.0 if is_cdn else float(raw_edge.get("weight", 0.70))
            else:
                weight = float(
                    raw_edge.get(
                        "weight",
                        0.85 if edge_label == EdgeLabel.TRANSFERS_TO else BASE_CLUSTER_WEIGHTS.get(dst_node.label, 0.75),
                    )
                )
            add_edge(
                make_edge(
                    src_node.node_id,
                    src_node.label,
                    dst_node.node_id,
                    dst_node.label,
                    edge_label,
                    weight=weight,
                    confidence=ConfidenceLevel(str(raw_edge.get("confidence", "high"))),
                    source_tool_call_id=pivot.tool_call_id,
                    provider_mode=pivot.provider_mode,
                    discriminator=str(props.get("reason", props.get("layer", ""))),
                    properties=props,
                )
            )

    return list(nodes.values()), list(edges.values())
