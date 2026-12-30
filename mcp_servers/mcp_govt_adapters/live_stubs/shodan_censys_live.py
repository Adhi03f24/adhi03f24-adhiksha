"""Live REST HTTP skeleton for Shodan and Censys host/favicon lookups.

Credentials are read from environment variables (or passed explicitly in tests):
- ``SHODAN_API_KEY`` (supports both ``host_lookup`` and ``favicon_pivot``)
- ``CENSYS_API_ID`` + ``CENSYS_API_SECRET`` (supports ``host_lookup`` fallback)

Secret values are never logged, placed in ``__repr__``, or returned in error text.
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
    ShodanCensysAdapter,
)

SHODAN_API_BASE = "https://api.shodan.io"
CENSYS_API_BASE = "https://search.censys.io"
_MAX_BANNER_LEN = 512


class ShodanCensysLiveAdapter(ShodanCensysAdapter):
    """Genuine async REST client skeleton for Shodan and Censys APIs."""

    def __init__(
        self,
        *,
        shodan_api_key: str | None = None,
        censys_api_id: str | None = None,
        censys_api_secret: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout_s: float = 15.0,
    ) -> None:
        self._shodan_api_key = (
            shodan_api_key if shodan_api_key is not None else os.getenv("SHODAN_API_KEY", "")
        ).strip()
        self._censys_api_id = (
            censys_api_id if censys_api_id is not None else os.getenv("CENSYS_API_ID", "")
        ).strip()
        self._censys_api_secret = (
            censys_api_secret
            if censys_api_secret is not None
            else os.getenv("CENSYS_API_SECRET", "")
        ).strip()
        self._transport = transport
        self._timeout_s = max(1.0, min(float(timeout_s), 60.0))

    def __repr__(self) -> str:
        present = self.configured_keys_present()
        return f"ShodanCensysLiveAdapter(configured_keys_present={present!r})"

    def configured_keys_present(self) -> list[str]:
        """Return configured environment key NAMES only (never secret values)."""
        present: list[str] = []
        if self._shodan_api_key:
            present.append("SHODAN_API_KEY")
        if self._censys_api_id:
            present.append("CENSYS_API_ID")
        if self._censys_api_secret:
            present.append("CENSYS_API_SECRET")
        return present

    def has_shodan(self) -> bool:
        return bool(self._shodan_api_key)

    def has_censys(self) -> bool:
        return bool(self._censys_api_id and self._censys_api_secret)

    def is_configured(self) -> bool:
        return self.has_shodan() or self.has_censys()

    def _sanitize_error(self, message: str) -> str:
        cleaned = message
        for secret in (self._shodan_api_key, self._censys_api_id, self._censys_api_secret):
            if secret:
                cleaned = cleaned.replace(secret, "[REDACTED]")
        redacted, _ = redact_secrets(cleaned)
        return redacted

    async def host_lookup(self, ip: str) -> tuple[dict[str, Any], ProviderMode]:
        validated = validate_ioc(IOCType.IP, ip, execution_mode=ExecutionMode.LIVE)
        if validated is None:
            raise AdapterError(f"Invalid IP address for host lookup: {ip!r}", error_code="INVALID_INPUT")
        target_ip = validated.normalized_value

        if self.has_shodan():
            return await self._shodan_host_lookup(target_ip), ProviderMode.LIVE
        if self.has_censys():
            return await self._censys_host_lookup(target_ip), ProviderMode.LIVE
        raise AdapterUnconfiguredError(
            "Live Shodan/Censys adapter requires SHODAN_API_KEY or CENSYS_API_ID + CENSYS_API_SECRET."
        )

    async def favicon_pivot(
        self, favicon_mmh3: str, max_results: int = 15
    ) -> tuple[dict[str, Any], ProviderMode]:
        validated = validate_ioc(IOCType.FAVICON_MMH3, str(favicon_mmh3), execution_mode=ExecutionMode.LIVE)
        if validated is None:
            raise AdapterError(
                f"Invalid signed 32-bit favicon MMH3 hash: {favicon_mmh3!r}",
                error_code="INVALID_INPUT",
            )
        if not self.has_shodan():
            raise AdapterUnconfiguredError(
                "Live favicon pivot requires SHODAN_API_KEY."
            )
        limit = max(1, min(int(max_results), 100))
        payload = await self._request_json(
            "GET",
            f"{SHODAN_API_BASE}/shodan/host/search",
            params={
                "key": self._shodan_api_key,
                "query": f"http.favicon.hash:{validated.normalized_value}",
            },
            provider_label="Shodan",
        )
        raw_matches = payload.get("matches", [])
        matching_hosts: list[dict[str, Any]] = []
        if isinstance(raw_matches, list):
            for match in raw_matches[:limit]:
                if not isinstance(match, dict):
                    continue
                hostnames = match.get("hostnames") or []
                domain = str(hostnames[0]) if isinstance(hostnames, list) and hostnames else ""
                ssl_sha = _extract_nested_str(match, ("ssl", "cert", "fingerprint", "sha256"))
                matching_hosts.append(
                    {
                        "ip": str(match.get("ip_str", "")),
                        "port": int(match.get("port", 0) or 0),
                        "domain": domain,
                        "ssl_sha256": ssl_sha,
                        "first_seen": str(match.get("timestamp", "")),
                    }
                )
        return {"matching_hosts": matching_hosts}, ProviderMode.LIVE

    async def _shodan_host_lookup(self, target_ip: str) -> dict[str, Any]:
        payload = await self._request_json(
            "GET",
            f"{SHODAN_API_BASE}/shodan/host/{target_ip}",
            params={"key": self._shodan_api_key},
            provider_label="Shodan",
        )
        services: list[dict[str, Any]] = []
        raw_data = payload.get("data", [])
        if isinstance(raw_data, list):
            for svc in raw_data:
                if not isinstance(svc, dict):
                    continue
                banner_raw = str(svc.get("data", ""))[:_MAX_BANNER_LEN]
                banner_clean, _ = redact_secrets(banner_raw)
                services.append(
                    {
                        "port": int(svc.get("port", 0) or 0),
                        "product": str(svc.get("product", "")),
                        "banner_sanitized": banner_clean,
                        "ssl_sha256": _extract_nested_str(svc, ("ssl", "cert", "fingerprint", "sha256")),
                    }
                )
        ports = payload.get("ports", [])
        hostnames = payload.get("hostnames", [])
        vulns = payload.get("vulns", [])
        return {
            "open_ports": [int(p) for p in ports if isinstance(p, int)],
            "services": services,
            "hostnames": [str(h) for h in hostnames] if isinstance(hostnames, list) else [],
            "vulns": [str(v) for v in vulns] if isinstance(vulns, list) else [],
            "org": str(payload.get("org", "")),
            "asn": str(payload.get("asn", "")),
        }

    async def _censys_host_lookup(self, target_ip: str) -> dict[str, Any]:
        payload = await self._request_json(
            "GET",
            f"{CENSYS_API_BASE}/api/v2/hosts/{target_ip}",
            auth=(self._censys_api_id, self._censys_api_secret),
            provider_label="Censys",
        )
        result = payload.get("result", {})
        if not isinstance(result, dict):
            result = {}
        services: list[dict[str, Any]] = []
        open_ports: list[int] = []
        raw_services = result.get("services", [])
        if isinstance(raw_services, list):
            for svc in raw_services:
                if not isinstance(svc, dict):
                    continue
                port = int(svc.get("port", 0) or 0)
                if port and port not in open_ports:
                    open_ports.append(port)
                banner_raw = str(svc.get("banner", ""))[:_MAX_BANNER_LEN]
                banner_clean, _ = redact_secrets(banner_raw)
                ssl_sha = _extract_nested_str(
                    svc, ("tls", "certificates", "leaf_data", "fingerprint")
                )
                services.append(
                    {
                        "port": port,
                        "product": str(svc.get("service_name", "")),
                        "banner_sanitized": banner_clean,
                        "ssl_sha256": ssl_sha,
                    }
                )
        dns_obj = result.get("dns", {})
        hostnames = dns_obj.get("names", []) if isinstance(dns_obj, dict) else []
        asn_obj = result.get("autonomous_system", {})
        asn_val = asn_obj.get("asn") if isinstance(asn_obj, dict) else None
        asn_str = f"AS{asn_val}" if asn_val is not None else ""
        org_str = str(asn_obj.get("name", "")) if isinstance(asn_obj, dict) else ""
        return {
            "open_ports": sorted(open_ports),
            "services": services,
            "hostnames": [str(h) for h in hostnames] if isinstance(hostnames, list) else [],
            "vulns": [],
            "org": org_str,
            "asn": asn_str,
        }

    async def _request_json(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, str] | None = None,
        auth: tuple[str, str] | None = None,
        provider_label: str,
    ) -> dict[str, Any]:
        try:
            async with httpx.AsyncClient(
                timeout=self._timeout_s,
                transport=self._transport,
                follow_redirects=False,
            ) as client:
                response = await client.request(method, url, params=params, auth=auth)
                response.raise_for_status()
                parsed = response.json()
        except httpx.HTTPStatusError as exc:
            status_code = exc.response.status_code
            raise AdapterError(
                self._sanitize_error(f"{provider_label} API returned HTTP {status_code}."),
                error_code=f"{provider_label.upper()}_HTTP_{status_code}",
                provider_mode=ProviderMode.LIVE,
            ) from None
        except httpx.HTTPError as exc:
            raise AdapterError(
                self._sanitize_error(f"{provider_label} request failed: {type(exc).__name__}"),
                error_code=f"{provider_label.upper()}_NETWORK_ERROR",
                provider_mode=ProviderMode.LIVE,
            ) from None
        except ValueError:
            raise AdapterError(
                f"{provider_label} returned invalid JSON.",
                error_code=f"{provider_label.upper()}_INVALID_JSON",
                provider_mode=ProviderMode.LIVE,
            ) from None
        if not isinstance(parsed, dict):
            raise AdapterError(
                f"{provider_label} returned non-object JSON payload.",
                error_code=f"{provider_label.upper()}_INVALID_JSON",
                provider_mode=ProviderMode.LIVE,
            )
        return parsed


def _extract_nested_str(mapping: dict[str, Any], path: tuple[str, ...]) -> str:
    current: Any = mapping
    for key in path:
        if not isinstance(current, dict):
            return ""
        current = current.get(key)
    return str(current) if isinstance(current, str) else ""
