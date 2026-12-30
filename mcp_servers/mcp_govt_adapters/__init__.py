"""PROJECT ADHIKSHA — Enterprise & Restricted Government Adapter Hub (FastMCP)."""

from mcp_servers.mcp_govt_adapters.interfaces import (
    BankUPIMuleAdapter,
    I4CRegistryAdapter,
    PassiveDNSAdapter,
    ShodanCensysAdapter,
    TelecomCDRAdapter,
)
from mcp_servers.mcp_govt_adapters.registry import AdapterRegistry
from mcp_servers.mcp_govt_adapters.server import mcp

__all__ = [
    "AdapterRegistry",
    "BankUPIMuleAdapter",
    "I4CRegistryAdapter",
    "PassiveDNSAdapter",
    "ShodanCensysAdapter",
    "TelecomCDRAdapter",
    "mcp",
]
