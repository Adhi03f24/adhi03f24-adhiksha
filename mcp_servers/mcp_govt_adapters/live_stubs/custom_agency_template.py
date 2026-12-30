"""Reference template for Kerala Police Cyberdome / I4C state-unit custom adapters.

How to connect a live internal agency API WITHOUT editing any agent or graph code:
1. Subclass the matching Protocol from ``mcp_servers.mcp_govt_adapters.interfaces``
   (e.g., ``BankUPIMuleAdapter``, ``TelecomCDRAdapter``, ``I4CRegistryAdapter``).
2. Read API base URLs and credentials strictly from environment variables.
   Never log secret values, and raise ``AdapterUnconfiguredError`` when missing
   so ``execution_mode="live"`` always fails closed.
3. Place your module under ``mcp_servers.mcp_govt_adapters.live_stubs.`` (or set
   ``GOVT_ADAPTERS_ALLOWED_MODULE_PREFIXES`` to your signed package namespace).
4. Copy ``adapters.yaml.example`` to ``adapters.yaml`` (or point
   ``GOVT_ADAPTERS_CONFIG`` to it), enable your adapter, and restart
   ``mcp-govt-adapters``.
5. Note on egress validation: internal government VPC/NIC gateways may sit on
   private RFC1918 addresses; validate endpoint hostnames against your agency's
   explicit allowlist and enforce mutual TLS (mTLS) in production deployments.
"""

from __future__ import annotations

import os
from typing import Any

import httpx

from adhiksha.schemas.enums import ExecutionMode, IOCType, ProviderMode
from adhiksha.security.ioc_validator import validate_ioc
from adhiksha.security.secret_redactor import redact_secrets
from mcp_servers.mcp_govt_adapters.interfaces import (
    AdapterError,
    AdapterUnconfiguredError,
    BankUPIMuleAdapter,
    I4CRegistryAdapter,
    TelecomCDRAdapter,
)

_KYC_REQUIRED_STATUS = "requires_sec_94_bnss"


class _AgencyHTTPBase:
    """Shared fail-closed async HTTP helper for reference agency adapters."""

    def __init__(
        self,
        *,
        base_url_env: str,
        token_env: str,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout_s: float = 20.0,
    ) -> None:
        self._base_url_env = base_url_env
        self._token_env = token_env
        self._base_url = os.getenv(base_url_env, "").strip().rstrip("/")
        self._token = os.getenv(token_env, "").strip()
        self._transport = transport
        self._timeout_s = max(1.0, min(float(timeout_s), 60.0))

    def _require_configured(self) -> tuple[str, str]:
        if not self._base_url or not self._token:
            raise AdapterUnconfiguredError(
                f"Custom agency adapter requires env vars {self._base_url_env} and {self._token_env}."
            )
        return self._base_url, self._token

    async def _post_json(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        base_url, token = self._require_configured()
        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "X-Legal-Authority": "Sec-94-BNSS-Pending-Verification",
        }
        try:
            async with httpx.AsyncClient(
                timeout=self._timeout_s,
                transport=self._transport,
                follow_redirects=False,
            ) as client:
                response = await client.post(f"{base_url}{path}", json=payload, headers=headers)
                response.raise_for_status()
                parsed = response.json()
        except httpx.HTTPStatusError as exc:
            raise AdapterError(
                f"Agency endpoint returned HTTP {exc.response.status_code}.",
                error_code=f"AGENCY_HTTP_{exc.response.status_code}",
                provider_mode=ProviderMode.LIVE,
            ) from None
        except httpx.HTTPError as exc:
            msg, _ = redact_secrets(f"Agency request failed: {type(exc).__name__}")
            raise AdapterError(
                msg.replace(token, "[REDACTED]"),
                error_code="AGENCY_NETWORK_ERROR",
                provider_mode=ProviderMode.LIVE,
            ) from None
        except ValueError:
            raise AdapterError(
                "Agency endpoint returned invalid JSON.",
                error_code="AGENCY_INVALID_JSON",
                provider_mode=ProviderMode.LIVE,
            ) from None
        if not isinstance(parsed, dict):
            raise AdapterError(
                "Agency endpoint returned non-object JSON payload.",
                error_code="AGENCY_INVALID_JSON",
                provider_mode=ProviderMode.LIVE,
            )
        return parsed


class CustomAgencyBankUPIMuleAdapter(_AgencyHTTPBase, BankUPIMuleAdapter):
    """Template NPCI / Bank Nodal mule-trail adapter (Cyberdome / I4C integration)."""

    def __init__(self, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        super().__init__(
            base_url_env="AGENCY_BANK_UPI_BASE_URL",
            token_env="AGENCY_BANK_UPI_API_TOKEN",
            transport=transport,
        )

    async def trace_mule_trail(
        self, identifier: str, id_type: str, max_hops: int = 3
    ) -> tuple[dict[str, Any], ProviderMode]:
        hops = max(1, min(int(max_hops), 6))
        result = await self._post_json(
            "/v1/upi/mule-trail",
            {"identifier": identifier.strip(), "id_type": id_type.strip().lower(), "max_hops": hops},
        )
        return (
            {
                "account_holder_redacted": str(result.get("account_holder_redacted", "")),
                "ifsc": str(result.get("ifsc", "")),
                "bank_name": str(result.get("bank_name", "")),
                "branch_city": str(result.get("branch_city", "")),
                "kyc_status": str(result.get("kyc_status") or _KYC_REQUIRED_STATUS),
                "transfers": list(result.get("transfers", [])),
            },
            ProviderMode.LIVE,
        )


class CustomAgencyTelecomCDRAdapter(_AgencyHTTPBase, TelecomCDRAdapter):
    """Template TSP / DoT nodal CDR & IPDR adapter (Cyberdome / state police integration)."""

    def __init__(self, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        super().__init__(
            base_url_env="AGENCY_TELECOM_CDR_BASE_URL",
            token_env="AGENCY_TELECOM_CDR_API_TOKEN",
            transport=transport,
        )

    async def query_cdr_ipdr(
        self, msisdn_or_ip: str, query_type: str, window_hours: int = 72
    ) -> tuple[dict[str, Any], ProviderMode]:
        kind = query_type.strip().lower()
        normalized = msisdn_or_ip.strip()
        if kind != "ipdr":
            validated = validate_ioc(IOCType.PHONE, msisdn_or_ip, execution_mode=ExecutionMode.LIVE)
            if validated is not None:
                normalized = validated.normalized_value
        result = await self._post_json(
            "/v1/telecom/cdr-ipdr",
            {
                "target": normalized,
                "query_type": kind,
                "window_hours": max(1, min(int(window_hours), 720)),
            },
        )
        return (
            {
                "operator_circle": str(result.get("operator_circle", "")),
                "imei_masked_list": list(result.get("imei_masked_list", [])),
                "imsi_hash_list": list(result.get("imsi_hash_list", [])),
                "cell_tower_regions": list(result.get("cell_tower_regions", [])),
                "co_located_numbers_count": int(result.get("co_located_numbers_count", 0)),
                "kyc_status": str(result.get("kyc_status") or _KYC_REQUIRED_STATUS),
            },
            ProviderMode.LIVE,
        )


class CustomAgencyI4CRegistryAdapter(_AgencyHTTPBase, I4CRegistryAdapter):
    """Template MHA I4C / NCRP suspect registry lookup adapter."""

    def __init__(self, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        super().__init__(
            base_url_env="AGENCY_I4C_BASE_URL",
            token_env="AGENCY_I4C_API_TOKEN",
            transport=transport,
        )

    async def lookup_suspect(
        self, ioc_type: str, value: str
    ) -> tuple[dict[str, Any], ProviderMode]:
        result = await self._post_json(
            "/v1/i4c/suspect-lookup",
            {"ioc_type": ioc_type.strip().lower(), "value": value.strip()},
        )
        return (
            {
                "matched_complaints_count": int(result.get("matched_complaints_count", 0)),
                "states_affected": list(result.get("states_affected", [])),
                "reported_loss_inr": int(result.get("reported_loss_inr", 0)),
                "linked_ack_ids": list(result.get("linked_ack_ids", [])),
                "ncrp_mo_tags": list(result.get("ncrp_mo_tags", [])),
            },
            ProviderMode.LIVE,
        )
