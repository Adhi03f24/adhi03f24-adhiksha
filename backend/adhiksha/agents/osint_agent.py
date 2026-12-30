"""Node 3 — OSINT & Infrastructure Attribution Agent (bounded pivot loop)."""

from __future__ import annotations

import datetime as dt
import ipaddress
import uuid
from typing import Any
from urllib.parse import urlparse

from adhiksha.agents.mcp_client import MCPToolClient
from adhiksha.api.events import EventBus
from adhiksha.schemas.action import DataGapItem
from adhiksha.schemas.analysis import OSINTPivotResult
from adhiksha.schemas.artifacts import IOCRecord
from adhiksha.schemas.enums import ConfidenceLevel, ExecutionMode, IOCType, ProviderMode
from adhiksha.schemas.ledger import LedgerRef
from adhiksha.schemas.state import InvestigationState
from adhiksha.security.ioc_validator import validate_ioc

_BENIGN_SCHEMA_HOSTS = frozenset(
    {
        "schemas.android.com",
        "www.w3.org",
        "w3.org",
        "ns.adobe.com",
        "xmlpull.org",
        "xmlns.com",
        "purl.org",
        "schemas.microsoft.com",
        "schemas.xmlsoap.org",
        "localhost",
        "demo-phish",
    }
)


def is_benign_or_local_url(raw_url: str) -> bool:
    """Return True for XML namespace URIs, loopback/private IPs, or local sandbox fixture hosts."""
    try:
        parsed = urlparse(raw_url.strip())
    except ValueError:
        return True
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return True
    if host in _BENIGN_SCHEMA_HOSTS or any(host.endswith(f".{h}") for h in ("local", "localhost", "internal")):
        return True
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
            return True
    except ValueError:
        pass
    return False


PIVOTABLE_TYPES = frozenset(
    {
        IOCType.DOMAIN,
        IOCType.URL,
        IOCType.IP,
        IOCType.APK_SHA256,
        IOCType.FIREBASE_DB,
        IOCType.TELEGRAM_BOT_HASH,
        IOCType.UPI_ID,
        IOCType.BANK_ACCOUNT,
        IOCType.PHONE,
        IOCType.CRYPTO_BTC,
        IOCType.CRYPTO_ETH,
        IOCType.CRYPTO_TRC20,
        IOCType.FAVICON_MMH3,
    }
)


def select_pivotable_iocs(state: InvestigationState, *, ignore_approval: bool = False) -> list[IOCRecord]:
    """Return unpivoted IOCs respecting P1-1 per-hop anti-canary officer allowlist and v1.1-3 noise filter."""
    pivoted = set(state.get("pivoted_ioc_ids", []))
    approved = state.get("approved_osint_ioc_ids")
    scope = state.get("osint_hop_approval_scope")
    depth = state.get("pivot_depth", 0)
    max_approved_depth = state.get("max_approved_pivot_depth")
    candidates: list[IOCRecord] = []
    for ioc in state.get("iocs", []):
        if ioc.ioc_type not in PIVOTABLE_TYPES:
            continue
        if ioc.ioc_id in pivoted:
            continue
        if ioc.ioc_type == IOCType.URL and is_benign_or_local_url(ioc.normalized_value):
            continue
        if ioc.ioc_type == IOCType.DOMAIN and (
            ioc.normalized_value.lower() in _BENIGN_SCHEMA_HOSTS
            or is_benign_or_local_url(f"https://{ioc.normalized_value}")
        ):
            continue
        if not ignore_approval and approved is not None:
            # Enforce explicit per-hop officer allowlist whenever scope is depth_0_only
            # or current hop exceeds pre-authorized depth (prevents silent canary hits).
            within_bulk_grant = (
                scope == "up_to_max_depth"
                and max_approved_depth is not None
                and depth <= max_approved_depth
            )
            if not within_bulk_grant and ioc.ioc_id not in approved:
                continue
        candidates.append(ioc)
    return candidates


async def run_osint_agent(
    state: InvestigationState,
    *,
    mcp_client: MCPToolClient,
    event_bus: EventBus,
) -> dict[str, Any]:
    case_id = state["case_id"]
    exec_mode: ExecutionMode = state["execution_mode"]
    depth = state.get("pivot_depth", 0)
    max_queries = state.get("max_osint_queries", 60)
    query_count = state.get("osint_query_count", 0)

    event_bus.publish(
        case_id=case_id,
        event_type="agent.started",
        agent="osint_agent",
        payload={"pivot_depth": depth},
    )

    candidates = select_pivotable_iocs(state)
    newly_pivoted: list[str] = []
    pivot_results: list[OSINTPivotResult] = []
    discovered_iocs: list[IOCRecord] = []
    gaps: list[DataGapItem] = []
    refs: list[LedgerRef] = []

    def _add_discovered(ioc_type: IOCType, value: str, tc_id: str, pmode: ProviderMode, meta: dict[str, Any] | None = None) -> str | None:
        v = validate_ioc(ioc_type, value, execution_mode=exec_mode)
        if v is None:
            return None
        discovered_iocs.append(
            IOCRecord(
                ioc_id=v.ioc_id,
                ioc_type=v.ioc_type,
                normalized_value=v.normalized_value,
                display_value=v.display_value,
                raw_value_hash=v.raw_value_hash,
                source_tool_call_id=tc_id,
                discovered_by_agent="osint_agent",
                pivot_depth=depth + 1,
                confidence=ConfidenceLevel.HIGH,
                provider_mode=pmode,
                first_seen_utc=dt.datetime.now(dt.UTC),
                metadata=dict(meta or {}),
            )
        )
        return v.ioc_id

    for ioc in candidates:
        if query_count >= max_queries:
            break
        newly_pivoted.append(ioc.ioc_id)

        plan: list[tuple[str, str, dict[str, Any]]] = []
        if ioc.ioc_type == IOCType.DOMAIN:
            plan = [
                ("mcp_osint_free", "osint_whois_rdap_lookup", {"target": ioc.normalized_value, "execution_mode": exec_mode.value}),
                ("mcp_osint_free", "osint_dns_and_subdomain_enum", {"domain": ioc.normalized_value, "execution_mode": exec_mode.value}),
                ("mcp_osint_free", "osint_urlscan_search", {"query": f"domain:{ioc.normalized_value}", "execution_mode": exec_mode.value}),
                ("mcp_osint_free", "osint_virustotal_lookup", {"ioc_type": "domain", "value": ioc.normalized_value, "execution_mode": exec_mode.value}),
                ("mcp_govt_adapters", "govt_passive_dns_history", {"indicator": ioc.normalized_value, "indicator_type": "domain", "execution_mode": exec_mode.value}),
            ]
        elif ioc.ioc_type == IOCType.URL:
            # Passive URLScan archive search only — never fetches untrusted URLs or benign XML/local URLs.
            if not is_benign_or_local_url(ioc.normalized_value):
                plan = [
                    ("mcp_osint_free", "osint_urlscan_search", {"query": f'page.url:"{ioc.normalized_value}"', "execution_mode": exec_mode.value}),
                ]
        elif ioc.ioc_type == IOCType.IP:
            plan = [
                ("mcp_osint_free", "osint_ip_geo_asn_lookup", {"ip": ioc.normalized_value, "execution_mode": exec_mode.value}),
                ("mcp_osint_free", "osint_abuseipdb_check", {"ip": ioc.normalized_value, "execution_mode": exec_mode.value}),
                ("mcp_osint_free", "osint_virustotal_lookup", {"ioc_type": "ip", "value": ioc.normalized_value, "execution_mode": exec_mode.value}),
                ("mcp_govt_adapters", "govt_shodan_censys_host_lookup", {"ip": ioc.normalized_value, "execution_mode": exec_mode.value}),
            ]
        elif ioc.ioc_type == IOCType.APK_SHA256:
            plan = [
                ("mcp_osint_free", "osint_virustotal_lookup", {"ioc_type": "hash", "value": ioc.normalized_value, "execution_mode": exec_mode.value}),
            ]
        elif ioc.ioc_type in {IOCType.UPI_ID, IOCType.BANK_ACCOUNT}:
            id_type = "upi" if ioc.ioc_type == IOCType.UPI_ID else "bank_account"
            plan = [
                ("mcp_govt_adapters", "govt_bank_upi_mule_trace", {"identifier": ioc.normalized_value, "id_type": id_type, "execution_mode": exec_mode.value}),
                ("mcp_govt_adapters", "govt_i4c_suspect_registry_lookup", {"ioc_type": id_type, "value": ioc.normalized_value, "execution_mode": exec_mode.value}),
            ]
        elif ioc.ioc_type == IOCType.PHONE:
            plan = [
                ("mcp_govt_adapters", "govt_telecom_cdr_ipdr_query", {"msisdn_or_ip": ioc.normalized_value, "query_type": "cdr", "execution_mode": exec_mode.value}),
            ]
        elif ioc.ioc_type == IOCType.TELEGRAM_BOT_HASH:
            plan = [
                ("mcp_osint_free", "osint_telegram_bot_inspect", {"token_sha256": ioc.normalized_value, "execution_mode": exec_mode.value}),
            ]
        elif ioc.ioc_type == IOCType.FIREBASE_DB:
            proj = ioc.normalized_value.split(".")[0].replace("-default-rtdb", "")
            plan = [
                ("mcp_osint_free", "osint_code_leak_search", {"query": proj, "execution_mode": exec_mode.value}),
            ]
        elif ioc.ioc_type in {IOCType.CRYPTO_BTC, IOCType.CRYPTO_ETH, IOCType.CRYPTO_TRC20}:
            chain = ioc.ioc_type.value.replace("crypto_", "")
            plan = [
                ("mcp_osint_free", "osint_crypto_wallet_trace", {"chain": chain, "address": ioc.normalized_value, "execution_mode": exec_mode.value}),
            ]
        elif ioc.ioc_type == IOCType.FAVICON_MMH3:
            plan = [
                ("mcp_govt_adapters", "govt_shodan_favicon_pivot", {"favicon_mmh3": ioc.normalized_value, "execution_mode": exec_mode.value}),
            ]

        for server_name, tool_name, args in plan:
            if query_count >= max_queries:
                break
            query_count += 1
            env, ref = await mcp_client.call_tool(
                server_name,
                tool_name,
                args,
                case_id=case_id,
                agent_name="osint_agent",
            )
            refs.append(ref)
            disc_ids: list[str] = []
            edges: list[dict[str, Any]] = []
            summary = f"{tool_name} queried {ioc.display_value}"

            if env.error or env.provider_mode == ProviderMode.UNCONFIGURED:
                reason = env.error or "Adapter unconfigured"
                gaps.append(
                    DataGapItem(
                        source=f"{server_name}.{tool_name}",
                        reason=reason,
                        impact="low",
                        remediation_hint="Configure optional API key or live government adapter in .env/adapters.yaml.",
                    )
                )
            else:
                data = env.data
                if tool_name == "osint_dns_and_subdomain_enum":
                    for ip_val in (data.get("records") or {}).get("A", []):
                        ip_id = _add_discovered(IOCType.IP, str(ip_val), env.tool_call_id, env.provider_mode)
                        if ip_id:
                            disc_ids.append(ip_id)
                        edges.append(
                            {
                                "edge_type": "HOSTED_ON",
                                "source_type": "domain",
                                "source_value": ioc.normalized_value,
                                "target_type": "ip",
                                "target_value": str(ip_val),
                                "confidence": "high",
                            }
                        )
                    summary = f"Resolved {len(edges)} A record(s) for {ioc.normalized_value}"
                elif tool_name == "osint_ip_geo_asn_lookup":
                    summary = f"IP {ioc.normalized_value} -> {data.get('asn', 'N/A')} ({data.get('as_org', 'unknown')}, {data.get('country_code', '?')})"
                elif tool_name == "govt_bank_upi_mule_trace":
                    transfers = data.get("transfers") or []
                    for tr in transfers:
                        dst = str(tr.get("to_id", ""))
                        src = str(tr.get("from_id", ioc.normalized_value))
                        target_meta = {
                            "bank_name": data.get("bank_name", "Unknown Bank"),
                            "branch_city": data.get("branch_city", ""),
                            "mule_layer": tr.get("layer", 2),
                        }
                        if ":" in dst:
                            bid = _add_discovered(IOCType.BANK_ACCOUNT, dst, env.tool_call_id, env.provider_mode, target_meta)
                            if bid:
                                disc_ids.append(bid)
                        elif dst.startswith("T") and len(dst) >= 26:
                            cid = _add_discovered(IOCType.CRYPTO_TRC20, dst, env.tool_call_id, env.provider_mode)
                            if cid:
                                disc_ids.append(cid)
                        edges.append(
                            {
                                "edge_type": "TRANSFERS_TO",
                                "source_value": src,
                                "target_value": dst,
                                "target_metadata": target_meta,
                                "confidence": "confirmed",
                                "properties": {
                                    "amount_inr": tr.get("amount_inr"),
                                    "layer": tr.get("layer", 2),
                                    "txn_count": tr.get("txn_count", 1),
                                    "timestamp_window": tr.get("timestamp_window", ""),
                                },
                            }
                        )
                    summary = f"Traced {len(transfers)} mule transfer(s) via {data.get('bank_name', 'Bank')}"
                elif tool_name == "osint_code_leak_search":
                    hits = data.get("hits") or []
                    for hit in hits:
                        alias = str(hit.get("author_alias", "")).strip()
                        if alias:
                            aid = _add_discovered(IOCType.ALIAS, alias, env.tool_call_id, env.provider_mode, {"source_type": "github"})
                            if aid:
                                disc_ids.append(aid)
                            edges.append(
                                {
                                    "edge_type": "SHARES_INFRA",
                                    "source_type": "firebase_db",
                                    "source_value": ioc.normalized_value,
                                    "target_type": "alias",
                                    "target_value": alias,
                                    "target_metadata": {"source_type": "github"},
                                    "properties": {"reason": "code_leak"},
                                }
                            )
                    summary = f"Found {len(hits)} code-leak reference(s)"
                elif tool_name == "govt_i4c_suspect_registry_lookup":
                    summary = f"I4C match: {data.get('matched_complaints_count', 0)} complaint(s), INR {data.get('reported_loss_inr', 0)}"
                elif tool_name == "govt_telecom_cdr_ipdr_query":
                    summary = f"TSP circle={data.get('operator_circle', 'N/A')}, towers={len(data.get('cell_tower_regions', []))}"
                elif tool_name == "osint_telegram_bot_inspect":
                    summary = f"Telegram bot @{data.get('username', 'unknown')} ({data.get('check_mode', 'gated')})"
                elif tool_name == "osint_crypto_wallet_trace":
                    summary = f"Crypto wallet balance={data.get('balance', '0')}, txs={data.get('tx_count', 0)}"
                elif tool_name == "osint_urlscan_search":
                    results = data.get("results") or []
                    summary = f"URLScan passive archive: {len(results)} match(es)"
                elif tool_name == "osint_virustotal_lookup":
                    mal = data.get("malicious_votes", data.get("last_analysis_stats", {}).get("malicious", 0) if isinstance(data.get("last_analysis_stats"), dict) else 0)
                    summary = f"VirusTotal ({ioc.ioc_type.value}): malicious={mal}"
                elif tool_name == "osint_abuseipdb_check":
                    summary = f"AbuseIPDB score={data.get('abuse_confidence_score', 'N/A')}, reports={data.get('total_reports', 0)}"

            piv = OSINTPivotResult(
                pivot_id=f"piv_{uuid.uuid4().hex[:12]}",
                pivot_depth=depth,
                query_ioc_id=ioc.ioc_id,
                query_ioc_value=ioc.display_value,
                adapter_name=server_name,
                tool_name=tool_name,
                provider_mode=env.provider_mode,
                tool_call_id=env.tool_call_id,
                summary=summary,
                discovered_ioc_ids=disc_ids,
                infra_edges=edges,
                raw_evidence_sha256=env.raw_output_sha256,
                error_code=env.error_code,
                duration_ms=env.duration_ms,
            )
            pivot_results.append(piv)
            event_bus.publish(
                case_id=case_id,
                event_type="osint.pivot_step",
                agent="osint_agent",
                payload={
                    "depth": depth,
                    "tool": tool_name,
                    "query": ioc.display_value,
                    "provider_mode": env.provider_mode.value,
                    "summary": summary,
                },
                ledger_entry_hash=ref.entry_hash,
            )

    event_bus.publish(
        case_id=case_id,
        event_type="agent.completed",
        agent="osint_agent",
        payload={"pivot_depth": depth, "pivots_executed": len(pivot_results)},
    )

    return {
        "pivoted_ioc_ids": newly_pivoted,
        "osint_results": pivot_results,
        "iocs": discovered_iocs,
        "pivot_depth": depth + 1,
        "osint_query_count": query_count,
        "data_gaps": gaps,
        "ledger_refs": refs,
        "step_count": state.get("step_count", 0) + 1,
    }
