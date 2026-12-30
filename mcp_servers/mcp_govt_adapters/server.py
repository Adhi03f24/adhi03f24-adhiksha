"""FastMCP server exposing all 7 enterprise & restricted government adapter tools."""

from __future__ import annotations

import argparse
import os
import time
from typing import Any

from mcp.server.fastmcp import FastMCP

from adhiksha.schemas.enums import ExecutionMode, IOCType, ProviderMode
from adhiksha.security.ioc_validator import validate_ioc
from mcp_servers.common.envelope import ToolEnvelope, build_envelope, error_envelope
from mcp_servers.mcp_govt_adapters.interfaces import (
    AdapterError,
    AdapterUnconfiguredError,
)
from mcp_servers.mcp_govt_adapters.registry import AdapterRegistry

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8104

mcp = FastMCP(
    "mcp-govt-adapters",
    stateless_http=True,
    host=DEFAULT_HOST,
    port=DEFAULT_PORT,
)

_override_registry: AdapterRegistry | None = None


def set_registry(registry: AdapterRegistry | None) -> None:
    """Override the active ``AdapterRegistry`` (primarily for tests)."""
    global _override_registry
    _override_registry = registry


def get_registry() -> AdapterRegistry:
    """Return the overridden registry or construct one from current environment."""
    if _override_registry is not None:
        return _override_registry
    return AdapterRegistry.from_env()


def _parse_execution_mode(raw: str) -> ExecutionMode | None:
    try:
        return ExecutionMode(str(raw).strip().lower())
    except ValueError:
        return None


def _unconfigured_envelope(
    *,
    tool_name: str,
    adapter_name: str,
    started_at: float,
    message: str | None = None,
) -> ToolEnvelope:
    detail = message or (
        f"Live adapter '{adapter_name}' is not configured. "
        "Mock/synthetic data is never returned when execution_mode='live'."
    )
    return error_envelope(
        tool_name=tool_name,
        error_code="ADAPTER_UNCONFIGURED",
        message=detail,
        provider_mode=ProviderMode.UNCONFIGURED,
        started_at=started_at,
        tainted=True,
        data={},
    )


async def _dispatch_adapter_call(
    *,
    tool_name: str,
    adapter_name: str,
    execution_mode: str,
    started_at: float,
    invoke: Any,
) -> ToolEnvelope:
    mode = _parse_execution_mode(execution_mode)
    if mode is None:
        return error_envelope(
            tool_name=tool_name,
            error_code="INVALID_EXECUTION_MODE",
            message=f"Unsupported execution_mode '{execution_mode}'; expected 'demo' or 'live'.",
            provider_mode=ProviderMode.UNCONFIGURED,
            started_at=started_at,
            tainted=True,
        )

    registry = get_registry()
    adapter = registry.resolve(adapter_name, mode)
    if adapter is None:
        return _unconfigured_envelope(
            tool_name=tool_name,
            adapter_name=adapter_name,
            started_at=started_at,
        )

    try:
        data, provider_mode = await invoke(adapter, mode)
    except AdapterUnconfiguredError as exc:
        return _unconfigured_envelope(
            tool_name=tool_name,
            adapter_name=adapter_name,
            started_at=started_at,
            message=str(exc),
        )
    except AdapterError as exc:
        return error_envelope(
            tool_name=tool_name,
            error_code=exc.error_code,
            message=str(exc),
            provider_mode=exc.provider_mode,
            started_at=started_at,
            tainted=True,
        )
    except Exception as exc:
        return error_envelope(
            tool_name=tool_name,
            error_code="ADAPTER_RUNTIME_ERROR",
            message=f"Adapter '{adapter_name}' failed: {type(exc).__name__}",
            provider_mode=ProviderMode.LIVE if mode == ExecutionMode.LIVE else ProviderMode.MOCK,
            started_at=started_at,
            tainted=True,
        )

    warnings: list[str] = []
    if provider_mode in {ProviderMode.DEMO_FIXTURE, ProviderMode.MOCK}:
        warnings.append(
            f"Synthetic {provider_mode.value} response from '{adapter_name}' (not live intelligence)."
        )
    return build_envelope(
        tool_name=tool_name,
        data=data,
        provider_mode=provider_mode,
        tainted=True,
        started_at=started_at,
        warnings=warnings,
    )


@mcp.tool()
async def govt_shodan_censys_host_lookup(
    ip: str,
    execution_mode: str = "demo",
) -> ToolEnvelope:
    """Query Shodan/Censys for open ports, services, hostnames, vulns, org, and ASN."""
    started_at = time.monotonic()
    mode = _parse_execution_mode(execution_mode)
    if mode is None:
        return error_envelope(
            tool_name="govt_shodan_censys_host_lookup",
            error_code="INVALID_EXECUTION_MODE",
            message=f"Unsupported execution_mode '{execution_mode}'; expected 'demo' or 'live'.",
            provider_mode=ProviderMode.UNCONFIGURED,
            started_at=started_at,
            tainted=True,
        )
    validated_ip = validate_ioc(IOCType.IP, ip, execution_mode=mode)
    if validated_ip is None:
        return error_envelope(
            tool_name="govt_shodan_censys_host_lookup",
            error_code="INVALID_INPUT",
            message=f"Invalid IP address: {ip!r}",
            provider_mode=ProviderMode.UNCONFIGURED,
            started_at=started_at,
            tainted=True,
        )

    async def _invoke(adapter: Any, _mode: ExecutionMode) -> tuple[dict[str, Any], ProviderMode]:
        return await adapter.host_lookup(validated_ip.normalized_value)

    return await _dispatch_adapter_call(
        tool_name="govt_shodan_censys_host_lookup",
        adapter_name="shodan_censys",
        execution_mode=execution_mode,
        started_at=started_at,
        invoke=_invoke,
    )


@mcp.tool()
async def govt_shodan_favicon_pivot(
    favicon_mmh3: str,
    max_results: int = 15,
    execution_mode: str = "demo",
) -> ToolEnvelope:
    """Pivot across Shodan by signed 32-bit favicon MurmurHash3 value."""
    started_at = time.monotonic()
    mode = _parse_execution_mode(execution_mode)
    if mode is None:
        return error_envelope(
            tool_name="govt_shodan_favicon_pivot",
            error_code="INVALID_EXECUTION_MODE",
            message=f"Unsupported execution_mode '{execution_mode}'; expected 'demo' or 'live'.",
            provider_mode=ProviderMode.UNCONFIGURED,
            started_at=started_at,
            tainted=True,
        )
    validated_hash = validate_ioc(IOCType.FAVICON_MMH3, str(favicon_mmh3), execution_mode=mode)
    if validated_hash is None:
        return error_envelope(
            tool_name="govt_shodan_favicon_pivot",
            error_code="INVALID_INPUT",
            message=f"Invalid signed 32-bit favicon MMH3 hash: {favicon_mmh3!r}",
            provider_mode=ProviderMode.UNCONFIGURED,
            started_at=started_at,
            tainted=True,
        )
    clamped_results = max(1, min(int(max_results), 100))

    async def _invoke(adapter: Any, _mode: ExecutionMode) -> tuple[dict[str, Any], ProviderMode]:
        return await adapter.favicon_pivot(validated_hash.normalized_value, clamped_results)

    return await _dispatch_adapter_call(
        tool_name="govt_shodan_favicon_pivot",
        adapter_name="shodan_censys",
        execution_mode=execution_mode,
        started_at=started_at,
        invoke=_invoke,
    )


@mcp.tool()
async def govt_passive_dns_history(
    indicator: str,
    indicator_type: str,
    execution_mode: str = "demo",
) -> ToolEnvelope:
    """Query historical passive DNS resolutions for a domain or IP."""
    started_at = time.monotonic()
    cleaned_indicator = indicator.strip()
    cleaned_type = indicator_type.strip().lower()
    if not cleaned_indicator or cleaned_type not in {"domain", "ip"}:
        return error_envelope(
            tool_name="govt_passive_dns_history",
            error_code="INVALID_INPUT",
            message="indicator must be non-empty and indicator_type must be 'domain' or 'ip'.",
            provider_mode=ProviderMode.UNCONFIGURED,
            started_at=started_at,
            tainted=True,
        )

    async def _invoke(adapter: Any, _mode: ExecutionMode) -> tuple[dict[str, Any], ProviderMode]:
        return await adapter.history(cleaned_indicator, cleaned_type)

    return await _dispatch_adapter_call(
        tool_name="govt_passive_dns_history",
        adapter_name="passive_dns",
        execution_mode=execution_mode,
        started_at=started_at,
        invoke=_invoke,
    )


@mcp.tool()
async def govt_bank_upi_mule_trace(
    identifier: str,
    id_type: str,
    max_hops: int = 3,
    execution_mode: str = "demo",
) -> ToolEnvelope:
    """Trace bank/UPI mule-account transfers (requires Sec 94 BNSS in live workflows)."""
    started_at = time.monotonic()
    cleaned_id = identifier.strip()
    cleaned_type = id_type.strip().lower()
    if not cleaned_id:
        return error_envelope(
            tool_name="govt_bank_upi_mule_trace",
            error_code="INVALID_INPUT",
            message="identifier must be non-empty.",
            provider_mode=ProviderMode.UNCONFIGURED,
            started_at=started_at,
            tainted=True,
        )
    clamped_hops = max(1, min(int(max_hops), 6))

    async def _invoke(adapter: Any, _mode: ExecutionMode) -> tuple[dict[str, Any], ProviderMode]:
        return await adapter.trace_mule_trail(cleaned_id, cleaned_type, clamped_hops)

    return await _dispatch_adapter_call(
        tool_name="govt_bank_upi_mule_trace",
        adapter_name="bank_upi_mule",
        execution_mode=execution_mode,
        started_at=started_at,
        invoke=_invoke,
    )


@mcp.tool()
async def govt_telecom_cdr_ipdr_query(
    msisdn_or_ip: str,
    query_type: str,
    window_hours: int = 72,
    execution_mode: str = "demo",
) -> ToolEnvelope:
    """Query telecom CDR/IPDR/tower-dump metadata (requires Sec 94 BNSS in live workflows)."""
    started_at = time.monotonic()
    cleaned_target = msisdn_or_ip.strip()
    cleaned_type = query_type.strip().lower()
    if not cleaned_target:
        return error_envelope(
            tool_name="govt_telecom_cdr_ipdr_query",
            error_code="INVALID_INPUT",
            message="msisdn_or_ip must be non-empty.",
            provider_mode=ProviderMode.UNCONFIGURED,
            started_at=started_at,
            tainted=True,
        )
    clamped_window = max(1, min(int(window_hours), 720))

    async def _invoke(adapter: Any, _mode: ExecutionMode) -> tuple[dict[str, Any], ProviderMode]:
        return await adapter.query_cdr_ipdr(cleaned_target, cleaned_type, clamped_window)

    return await _dispatch_adapter_call(
        tool_name="govt_telecom_cdr_ipdr_query",
        adapter_name="telecom_cdr",
        execution_mode=execution_mode,
        started_at=started_at,
        invoke=_invoke,
    )


@mcp.tool()
async def govt_i4c_suspect_registry_lookup(
    ioc_type: str,
    value: str,
    execution_mode: str = "demo",
) -> ToolEnvelope:
    """Correlate an IOC against the MHA I4C / NCRP suspect registry."""
    started_at = time.monotonic()
    cleaned_type = ioc_type.strip().lower()
    cleaned_value = value.strip()
    if not cleaned_type or not cleaned_value:
        return error_envelope(
            tool_name="govt_i4c_suspect_registry_lookup",
            error_code="INVALID_INPUT",
            message="ioc_type and value must be non-empty.",
            provider_mode=ProviderMode.UNCONFIGURED,
            started_at=started_at,
            tainted=True,
        )

    async def _invoke(adapter: Any, _mode: ExecutionMode) -> tuple[dict[str, Any], ProviderMode]:
        return await adapter.lookup_suspect(cleaned_type, cleaned_value)

    return await _dispatch_adapter_call(
        tool_name="govt_i4c_suspect_registry_lookup",
        adapter_name="i4c_registry",
        execution_mode=execution_mode,
        started_at=started_at,
        invoke=_invoke,
    )


@mcp.tool()
async def govt_list_adapter_capabilities() -> ToolEnvelope:
    """Report live/mock/unconfigured status and env key NAMES (never values) for all adapters."""
    started_at = time.monotonic()
    registry = get_registry()
    adapters = registry.list_capabilities()
    return build_envelope(
        tool_name="govt_list_adapter_capabilities",
        data={
            "adapters": adapters,
            "execution_mode_env": os.getenv("EXECUTION_MODE", ExecutionMode.DEMO.value),
        },
        provider_mode=ProviderMode.LIVE,
        tainted=False,
        started_at=started_at,
        warnings=list(registry.warnings),
    )


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="ADHIKSHA mcp-govt-adapters FastMCP server")
    parser.add_argument(
        "--transport",
        choices=("stdio", "streamable-http"),
        default="streamable-http",
    )
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    args = parse_args(argv)
    mcp.settings.host = args.host
    mcp.settings.port = args.port
    mcp.run(transport=args.transport)


if __name__ == "__main__":
    main()
