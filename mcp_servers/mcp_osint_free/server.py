"""FastMCP server entrypoint for mcp-osint-free (9 free-tier OSINT tools, port 8103)."""

from __future__ import annotations

import argparse
from typing import Literal

from mcp.server.fastmcp import FastMCP

from mcp_servers.common.envelope import ToolEnvelope
from mcp_servers.mcp_osint_free.crypto_tools import crypto_wallet_trace
from mcp_servers.mcp_osint_free.domain_ip_tools import (
    dns_and_subdomain_enum,
    ip_geo_asn_lookup,
    whois_rdap_lookup,
)
from mcp_servers.mcp_osint_free.telegram_passive import telegram_bot_inspect
from mcp_servers.mcp_osint_free.threat_intel_tools import (
    abuseipdb_check,
    code_leak_search,
    urlscan_search,
    virustotal_lookup,
)


def create_server(host: str = "127.0.0.1", port: int = 8103) -> FastMCP:
    """Create and configure the mcp-osint-free FastMCP server with all 9 tools."""
    server = FastMCP("mcp-osint-free", stateless_http=True, host=host, port=port)

    @server.tool()
    async def osint_whois_rdap_lookup(
        target: str,
        execution_mode: str = "demo",
    ) -> ToolEnvelope:
        """Look up RDAP/WHOIS registration metadata for a domain or IP address."""
        return await whois_rdap_lookup(target=target, execution_mode=execution_mode)

    @server.tool()
    async def osint_dns_and_subdomain_enum(
        domain: str,
        include_crtsh: bool = True,
        max_subdomains: int = 50,
        execution_mode: str = "demo",
    ) -> ToolEnvelope:
        """Resolve DNS records (A/AAAA/MX/NS/TXT/CNAME/SOA) and crt.sh subdomains."""
        return await dns_and_subdomain_enum(
            domain=domain,
            include_crtsh=include_crtsh,
            max_subdomains=max_subdomains,
            execution_mode=execution_mode,
        )

    @server.tool()
    async def osint_ip_geo_asn_lookup(
        ip: str,
        execution_mode: str = "demo",
    ) -> ToolEnvelope:
        """Look up IP geolocation, ASN, hosting/CDN tags, and abuse contacts."""
        return await ip_geo_asn_lookup(ip=ip, execution_mode=execution_mode)

    @server.tool()
    async def osint_urlscan_search(
        query: str,
        max_results: int = 10,
        execution_mode: str = "demo",
    ) -> ToolEnvelope:
        """Search URLScan.io public scan archive for infrastructure matches."""
        return await urlscan_search(
            query=query,
            max_results=max_results,
            execution_mode=execution_mode,
        )

    @server.tool()
    async def osint_virustotal_lookup(
        ioc_type: str,
        value: str,
        execution_mode: str = "demo",
    ) -> ToolEnvelope:
        """Query VirusTotal v3 reputation for an IP, domain, URL, or file hash."""
        return await virustotal_lookup(
            ioc_type=ioc_type,
            value=value,
            execution_mode=execution_mode,
        )

    @server.tool()
    async def osint_abuseipdb_check(
        ip: str,
        max_age_days: int = 90,
        execution_mode: str = "demo",
    ) -> ToolEnvelope:
        """Check IP abuse confidence score and historical reports via AbuseIPDB v2."""
        return await abuseipdb_check(
            ip=ip,
            max_age_days=max_age_days,
            execution_mode=execution_mode,
        )

    @server.tool()
    async def osint_code_leak_search(
        query: str,
        max_results: int = 10,
        execution_mode: str = "demo",
    ) -> ToolEnvelope:
        """Search public code repositories/pastes for leaked infrastructure markers."""
        return await code_leak_search(
            query=query,
            max_results=max_results,
            execution_mode=execution_mode,
        )

    @server.tool()
    async def osint_crypto_wallet_trace(
        chain: str,
        address: str,
        max_txs: int = 20,
        execution_mode: str = "demo",
    ) -> ToolEnvelope:
        """Trace public BTC, ETH, or TRC-20 wallet balances and counterparties."""
        return await crypto_wallet_trace(
            chain=chain,
            address=address,
            max_txs=max_txs,
            execution_mode=execution_mode,
        )

    @server.tool()
    async def osint_telegram_bot_inspect(
        token_sha256: str,
        vault_token_ref: str | None = None,
        execution_mode: str = "demo",
    ) -> ToolEnvelope:
        """Passively inspect a Telegram bot via strictly gated read-only getMe only."""
        return await telegram_bot_inspect(
            token_sha256=token_sha256,
            vault_token_ref=vault_token_ref,
            execution_mode=execution_mode,
        )

    return server


mcp = create_server()


def main() -> None:
    """CLI entrypoint supporting stdio and streamable-http transports."""
    parser = argparse.ArgumentParser(description="PROJECT ADHIKSHA mcp-osint-free FastMCP server")
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http"],
        default="stdio",
        help="MCP transport mode",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host for streamable-http")
    parser.add_argument("--port", type=int, default=8103, help="Bind port for streamable-http")
    args = parser.parse_args()

    transport: Literal["stdio", "streamable-http"] = args.transport
    server = create_server(host=args.host, port=args.port)
    server.run(transport=transport)


if __name__ == "__main__":
    main()
