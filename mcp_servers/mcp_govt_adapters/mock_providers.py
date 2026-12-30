"""Deterministic Safe Demo & mock providers for mcp-govt-adapters.

Forensic transparency rules:
- Seeded hits from ``syndicate_demo_dataset.json`` return ``ProviderMode.DEMO_FIXTURE``.
- Unseeded synthetic lookups (such as the demo favicon MMH3 pivot ``1465214680``
  which is absent from the JSON fixture) return ``ProviderMode.MOCK``.
- These providers are NEVER invoked when ``execution_mode == "live"``.
"""

from __future__ import annotations

import copy
import json
import logging
from collections import deque
from typing import Any

from adhiksha.schemas.enums import ExecutionMode, IOCType, ProviderMode
from adhiksha.security.ioc_validator import validate_ioc
from mcp_servers.common.envelope import load_demo_dataset
from mcp_servers.mcp_govt_adapters.interfaces import (
    BankUPIMuleAdapter,
    I4CRegistryAdapter,
    PassiveDNSAdapter,
    ShodanCensysAdapter,
    TelecomCDRAdapter,
)

logger = logging.getLogger(__name__)

_SYNTHETIC_FAVICON_MMH3 = "1465214680"
_SYNTHETIC_FAVICON_MATCHES: tuple[dict[str, Any], ...] = (
    {
        "ip": "203.0.113.42",
        "port": 443,
        "domain": "echallan-demo.invalid",
        "ssl_sha256": "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff",
        "first_seen": "2026-11-14",
    },
    {
        "ip": "203.0.113.42",
        "port": 443,
        "domain": "kseb-kyc-demo.invalid",
        "ssl_sha256": "1111222233334444555566667777888899990000aaaabbbbccccddddeeeeffff",
        "first_seen": "2026-11-01",
    },
)
_KYC_REQUIRED_STATUS = "requires_sec_94_bnss"


def _safe_load_dataset(dataset: dict[str, Any] | None) -> dict[str, Any]:
    """Load the demo dataset defensively, returning an empty mapping if unavailable."""
    if dataset is not None:
        return copy.deepcopy(dataset)
    try:
        loaded = load_demo_dataset()
    except (FileNotFoundError, OSError, ValueError, json.JSONDecodeError) as exc:
        logger.warning("Demo dataset unavailable; falling back to empty mock state: %s", exc)
        return {}
    return loaded if isinstance(loaded, dict) else {}


def _lookup_case_insensitive(section: dict[str, Any], candidates: list[str]) -> tuple[str, Any] | None:
    """Match a key against ``section`` using exact order then case-insensitive fallback."""
    for key in candidates:
        if key and key in section:
            return key, section[key]
    lower_map = {str(k).lower(): k for k in section}
    for key in candidates:
        if not key:
            continue
        matched_key = lower_map.get(key.lower())
        if matched_key is not None:
            return matched_key, section[matched_key]
    return None


def _normalize_ip(raw_ip: str) -> str:
    validated = validate_ioc(IOCType.IP, raw_ip, execution_mode=ExecutionMode.DEMO)
    return validated.normalized_value if validated is not None else raw_ip.strip()


def _normalize_domain(raw_domain: str) -> str:
    validated = validate_ioc(IOCType.DOMAIN, raw_domain, execution_mode=ExecutionMode.DEMO)
    if validated is not None:
        return validated.normalized_value
    return raw_domain.strip().lower().rstrip(".")


def _normalize_phone(raw_phone: str) -> str:
    validated = validate_ioc(IOCType.PHONE, raw_phone, execution_mode=ExecutionMode.DEMO)
    return validated.normalized_value if validated is not None else raw_phone.strip()


class MockShodanCensysAdapter(ShodanCensysAdapter):
    """Deterministic demo/mock implementation of ``ShodanCensysAdapter``."""

    def __init__(self, dataset: dict[str, Any] | None = None) -> None:
        self._dataset = _safe_load_dataset(dataset)

    async def host_lookup(self, ip: str) -> tuple[dict[str, Any], ProviderMode]:
        section = self._dataset.get("shodan_censys", {})
        normalized_ip = _normalize_ip(ip)
        if isinstance(section, dict) and normalized_ip in section:
            entry = copy.deepcopy(section[normalized_ip])
            return (
                {
                    "open_ports": list(entry.get("open_ports", [])),
                    "services": list(entry.get("services", [])),
                    "hostnames": list(entry.get("hostnames", [])),
                    "vulns": list(entry.get("vulns", [])),
                    "org": str(entry.get("org", "")),
                    "asn": str(entry.get("asn", "")),
                },
                ProviderMode.DEMO_FIXTURE,
            )
        return (
            {
                "open_ports": [],
                "services": [],
                "hostnames": [],
                "vulns": [],
                "org": "Unknown (Unseeded Demo IP)",
                "asn": "",
            },
            ProviderMode.MOCK,
        )

    async def favicon_pivot(
        self, favicon_mmh3: str, max_results: int = 15
    ) -> tuple[dict[str, Any], ProviderMode]:
        limit = max(0, min(int(max_results), 100))
        key = str(favicon_mmh3).strip()
        section = self._dataset.get("shodan_favicon_pivot", {})
        if isinstance(section, dict) and key in section:
            rows = section[key]
            if isinstance(rows, list):
                return (
                    {"matching_hosts": copy.deepcopy(rows[:limit])},
                    ProviderMode.DEMO_FIXTURE,
                )
        if key == _SYNTHETIC_FAVICON_MMH3:
            return (
                {"matching_hosts": copy.deepcopy(list(_SYNTHETIC_FAVICON_MATCHES[:limit]))},
                ProviderMode.MOCK,
            )
        return {"matching_hosts": []}, ProviderMode.MOCK


class MockPassiveDNSAdapter(PassiveDNSAdapter):
    """Deterministic demo/mock implementation of ``PassiveDNSAdapter``."""

    def __init__(self, dataset: dict[str, Any] | None = None) -> None:
        self._dataset = _safe_load_dataset(dataset)

    async def history(
        self, indicator: str, indicator_type: str
    ) -> tuple[dict[str, Any], ProviderMode]:
        section = self._dataset.get("passive_dns", {})
        if not isinstance(section, dict):
            return {"resolutions": []}, ProviderMode.MOCK

        kind = indicator_type.strip().lower()
        key = _normalize_ip(indicator) if kind == "ip" else _normalize_domain(indicator)
        hit = _lookup_case_insensitive(section, [indicator.strip(), key])
        if hit is not None and isinstance(hit[1], list):
            return {"resolutions": copy.deepcopy(hit[1])}, ProviderMode.DEMO_FIXTURE

        # Secondary scan so domains present only in reverse-IP entries
        # (e.g., kseb-kyc-demo.invalid under 203.0.113.42) resolve cleanly.
        matches: list[dict[str, Any]] = []
        seen: set[tuple[str, str, str, str, str]] = set()
        for rows in section.values():
            if not isinstance(rows, list):
                continue
            for row in rows:
                if not isinstance(row, dict):
                    continue
                domain_val = str(row.get("domain", "")).lower().rstrip(".")
                ip_val = str(row.get("ip", "")).strip()
                if (kind == "ip" and ip_val == key) or (kind != "ip" and domain_val == key):
                    dedup = (
                        domain_val,
                        ip_val,
                        str(row.get("first_seen", "")),
                        str(row.get("last_seen", "")),
                        str(row.get("source", "")),
                    )
                    if dedup not in seen:
                        seen.add(dedup)
                        matches.append(copy.deepcopy(row))
        if matches:
            return {"resolutions": matches}, ProviderMode.DEMO_FIXTURE
        return {"resolutions": []}, ProviderMode.MOCK


class MockBankUPIMuleAdapter(BankUPIMuleAdapter):
    """Deterministic demo/mock implementation of ``BankUPIMuleAdapter``."""

    def __init__(self, dataset: dict[str, Any] | None = None) -> None:
        self._dataset = _safe_load_dataset(dataset)

    async def trace_mule_trail(
        self, identifier: str, id_type: str, max_hops: int = 3
    ) -> tuple[dict[str, Any], ProviderMode]:
        section = self._dataset.get("bank_upi_mule", {})
        if not isinstance(section, dict):
            return self._empty_mock_response(), ProviderMode.MOCK

        hops = max(1, min(int(max_hops), 6))
        candidates = self._candidate_keys(identifier, id_type)
        root_hit = _lookup_case_insensitive(section, candidates)
        if root_hit is None or not isinstance(root_hit[1], dict):
            return self._empty_mock_response(), ProviderMode.MOCK

        root_key, root_entry = root_hit
        collected_transfers: list[dict[str, Any]] = []
        seen_edges: set[tuple[str, str, int, int, str]] = set()
        visited_nodes: set[str] = {root_key.lower()}
        queue: deque[tuple[str, dict[str, Any], int]] = deque([(root_key, root_entry, 1)])

        while queue:
            _, entry, depth = queue.popleft()
            raw_transfers = entry.get("transfers", [])
            if not isinstance(raw_transfers, list):
                continue
            for txn in raw_transfers:
                if not isinstance(txn, dict):
                    continue
                edge_key = (
                    str(txn.get("from_id", "")),
                    str(txn.get("to_id", "")),
                    int(txn.get("amount_inr", 0)),
                    int(txn.get("layer", 0)),
                    str(txn.get("timestamp_window", "")),
                )
                if edge_key not in seen_edges:
                    seen_edges.add(edge_key)
                    collected_transfers.append(copy.deepcopy(txn))
                if depth < hops:
                    next_id = str(txn.get("to_id", "")).strip()
                    if next_id and next_id.lower() not in visited_nodes:
                        next_hit = _lookup_case_insensitive(section, [next_id])
                        if next_hit is not None and isinstance(next_hit[1], dict):
                            visited_nodes.add(next_hit[0].lower())
                            queue.append((next_hit[0], next_hit[1], depth + 1))

        return (
            {
                "account_holder_redacted": str(root_entry.get("account_holder_redacted", "")),
                "ifsc": str(root_entry.get("ifsc", "")),
                "bank_name": str(root_entry.get("bank_name", "")),
                "branch_city": str(root_entry.get("branch_city", "")),
                "kyc_status": _KYC_REQUIRED_STATUS,
                "transfers": collected_transfers,
            },
            ProviderMode.DEMO_FIXTURE,
        )

    @staticmethod
    def _candidate_keys(identifier: str, id_type: str) -> list[str]:
        raw = identifier.strip()
        kind = id_type.strip().lower()
        candidates = [raw]
        if kind in {"upi", "upi_id"}:
            validated = validate_ioc(IOCType.UPI_ID, raw, execution_mode=ExecutionMode.DEMO)
            if validated is not None:
                candidates.insert(0, validated.normalized_value)
            candidates.append(raw.lower())
        elif kind in {"bank_account", "account"}:
            validated = validate_ioc(IOCType.BANK_ACCOUNT, raw, execution_mode=ExecutionMode.DEMO)
            if validated is not None:
                candidates.insert(0, validated.normalized_value)
            candidates.append(raw.upper())
        else:
            candidates.extend([raw.lower(), raw.upper()])
        return candidates

    @staticmethod
    def _empty_mock_response() -> dict[str, Any]:
        return {
            "account_holder_redacted": "Unknown / Unseeded (Requires Sec 94 BNSS)",
            "ifsc": "",
            "bank_name": "",
            "branch_city": "",
            "kyc_status": _KYC_REQUIRED_STATUS,
            "transfers": [],
        }


class MockTelecomCDRAdapter(TelecomCDRAdapter):
    """Deterministic demo/mock implementation of ``TelecomCDRAdapter``."""

    def __init__(self, dataset: dict[str, Any] | None = None) -> None:
        self._dataset = _safe_load_dataset(dataset)

    async def query_cdr_ipdr(
        self, msisdn_or_ip: str, query_type: str, window_hours: int = 72
    ) -> tuple[dict[str, Any], ProviderMode]:
        _ = window_hours
        section = self._dataset.get("telecom_cdr", {})
        if not isinstance(section, dict):
            return self._empty_mock_response(), ProviderMode.MOCK

        kind = query_type.strip().lower()
        if kind == "ipdr":
            ip_val = validate_ioc(IOCType.IP, msisdn_or_ip, execution_mode=ExecutionMode.DEMO)
            lookup_key = ip_val.normalized_value if ip_val is not None else _normalize_phone(msisdn_or_ip)
        else:
            lookup_key = _normalize_phone(msisdn_or_ip)

        hit = _lookup_case_insensitive(section, [lookup_key, msisdn_or_ip.strip()])
        if hit is not None and isinstance(hit[1], dict):
            entry = copy.deepcopy(hit[1])
            return (
                {
                    "operator_circle": str(entry.get("operator_circle", "")),
                    "imei_masked_list": list(entry.get("imei_masked_list", [])),
                    "imsi_hash_list": list(entry.get("imsi_hash_list", [])),
                    "cell_tower_regions": list(entry.get("cell_tower_regions", [])),
                    "co_located_numbers_count": int(entry.get("co_located_numbers_count", 0)),
                    "kyc_status": _KYC_REQUIRED_STATUS,
                },
                ProviderMode.DEMO_FIXTURE,
            )
        return self._empty_mock_response(), ProviderMode.MOCK

    @staticmethod
    def _empty_mock_response() -> dict[str, Any]:
        return {
            "operator_circle": "Unknown (Unseeded Demo TSP)",
            "imei_masked_list": [],
            "imsi_hash_list": [],
            "cell_tower_regions": [],
            "co_located_numbers_count": 0,
            "kyc_status": _KYC_REQUIRED_STATUS,
        }


class MockI4CRegistryAdapter(I4CRegistryAdapter):
    """Deterministic demo/mock implementation of ``I4CRegistryAdapter``."""

    def __init__(self, dataset: dict[str, Any] | None = None) -> None:
        self._dataset = _safe_load_dataset(dataset)

    async def lookup_suspect(
        self, ioc_type: str, value: str
    ) -> tuple[dict[str, Any], ProviderMode]:
        section = self._dataset.get("i4c_registry", {})
        if not isinstance(section, dict):
            return self._empty_mock_response(), ProviderMode.MOCK

        candidates = [value.strip(), value.strip().lower()]
        validated = validate_ioc(ioc_type, value, execution_mode=ExecutionMode.DEMO)
        if validated is not None:
            candidates.insert(0, validated.normalized_value)

        hit = _lookup_case_insensitive(section, candidates)
        if hit is not None and isinstance(hit[1], dict):
            entry = copy.deepcopy(hit[1])
            return (
                {
                    "matched_complaints_count": int(entry.get("matched_complaints_count", 0)),
                    "states_affected": list(entry.get("states_affected", [])),
                    "reported_loss_inr": int(entry.get("reported_loss_inr", 0)),
                    "linked_ack_ids": list(entry.get("linked_ack_ids", [])),
                    "ncrp_mo_tags": list(entry.get("ncrp_mo_tags", [])),
                },
                ProviderMode.DEMO_FIXTURE,
            )
        return self._empty_mock_response(), ProviderMode.MOCK

    @staticmethod
    def _empty_mock_response() -> dict[str, Any]:
        return {
            "matched_complaints_count": 0,
            "states_affected": [],
            "reported_loss_inr": 0,
            "linked_ack_ids": [],
            "ncrp_mo_tags": [],
        }
