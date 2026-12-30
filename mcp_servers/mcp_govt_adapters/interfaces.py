"""Abstract adapter interfaces and capability contracts for mcp-govt-adapters.

Government agencies and enterprise operators can implement these Protocols
(either via explicit subclassing or structural duck typing) and register them
in ``adapters.yaml`` without modifying any agent or LangGraph workflow code.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from adhiksha.schemas.enums import ProviderMode


class AdapterError(RuntimeError):
    """Structured error raised by live or custom government adapters."""

    def __init__(
        self,
        message: str,
        *,
        error_code: str = "ADAPTER_ERROR",
        provider_mode: ProviderMode = ProviderMode.LIVE,
    ) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.provider_mode = provider_mode


class AdapterUnconfiguredError(AdapterError):
    """Raised when a live adapter or its required credentials are not configured."""

    def __init__(self, message: str) -> None:
        super().__init__(
            message,
            error_code="ADAPTER_UNCONFIGURED",
            provider_mode=ProviderMode.UNCONFIGURED,
        )


@dataclass(frozen=True)
class AdapterCapability:
    """Non-secret capability summary returned by ``list_capabilities()``."""

    name: str
    interface: str
    provider_mode: ProviderMode
    configured_keys_present: tuple[str, ...]
    requires_legal_authority: bool
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "interface": self.interface,
            "provider_mode": self.provider_mode.value,
            "configured_keys_present": list(self.configured_keys_present),
            "requires_legal_authority": self.requires_legal_authority,
        }


@runtime_checkable
class ShodanCensysAdapter(Protocol):
    """Enterprise internet-scan adapter (Shodan / Censys)."""

    async def host_lookup(self, ip: str) -> tuple[dict[str, Any], ProviderMode]:
        """Return open ports, services, hostnames, vulns, org, and ASN for an IP."""
        ...

    async def favicon_pivot(
        self, favicon_mmh3: str, max_results: int = 15
    ) -> tuple[dict[str, Any], ProviderMode]:
        """Return matching hosts sharing a Shodan-compatible signed 32-bit favicon MMH3 hash."""
        ...


@runtime_checkable
class PassiveDNSAdapter(Protocol):
    """Historical DNS resolution intelligence adapter."""

    async def history(
        self, indicator: str, indicator_type: str
    ) -> tuple[dict[str, Any], ProviderMode]:
        """Return historical domain<->IP resolution records for a domain or IP."""
        ...


@runtime_checkable
class BankUPIMuleAdapter(Protocol):
    """Restricted bank/NPCI UPI mule-trail adapter (Sec 94 BNSS workflow)."""

    async def trace_mule_trail(
        self, identifier: str, id_type: str, max_hops: int = 3
    ) -> tuple[dict[str, Any], ProviderMode]:
        """Return redacted account metadata and layered transfer edges."""
        ...


@runtime_checkable
class TelecomCDRAdapter(Protocol):
    """Restricted TSP CDR/IPDR/tower-dump adapter (Sec 94 BNSS workflow)."""

    async def query_cdr_ipdr(
        self, msisdn_or_ip: str, query_type: str, window_hours: int = 72
    ) -> tuple[dict[str, Any], ProviderMode]:
        """Return operator circle, masked IMEIs, IMSI hashes, and cell-tower regions."""
        ...


@runtime_checkable
class I4CRegistryAdapter(Protocol):
    """Restricted MHA I4C / NCRP suspect registry correlation adapter."""

    async def lookup_suspect(
        self, ioc_type: str, value: str
    ) -> tuple[dict[str, Any], ProviderMode]:
        """Return complaint counts, affected states, loss totals, and linked NCRP ack IDs."""
        ...


ADAPTER_INTERFACES: dict[str, type[Any]] = {
    "ShodanCensysAdapter": ShodanCensysAdapter,
    "PassiveDNSAdapter": PassiveDNSAdapter,
    "BankUPIMuleAdapter": BankUPIMuleAdapter,
    "TelecomCDRAdapter": TelecomCDRAdapter,
    "I4CRegistryAdapter": I4CRegistryAdapter,
}

ADAPTER_NAME_TO_INTERFACE: dict[str, str] = {
    "shodan_censys": "ShodanCensysAdapter",
    "passive_dns": "PassiveDNSAdapter",
    "bank_upi_mule": "BankUPIMuleAdapter",
    "telecom_cdr": "TelecomCDRAdapter",
    "i4c_registry": "I4CRegistryAdapter",
}

INTERFACE_LEGAL_AUTHORITY: dict[str, bool] = {
    "shodan_censys": False,
    "passive_dns": False,
    "bank_upi_mule": True,
    "telecom_cdr": True,
    "i4c_registry": True,
}
