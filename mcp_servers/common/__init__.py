"""Shared envelope, dataset loader, and YARA utilities for ADHIKSHA MCP servers."""

from mcp_servers.common.envelope import (
    ToolEnvelope,
    build_envelope,
    canonical_output_sha256,
    error_envelope,
    load_demo_dataset,
    new_tool_call_id,
)
from mcp_servers.common.yara_engine import (
    DEFAULT_RULES_DIR,
    compile_rules,
    compute_structural_fingerprint,
    scan_bytes,
    scan_file,
    scan_text,
    scan_zip_entries,
)

__all__ = [
    "DEFAULT_RULES_DIR",
    "ToolEnvelope",
    "build_envelope",
    "canonical_output_sha256",
    "compile_rules",
    "compute_structural_fingerprint",
    "error_envelope",
    "load_demo_dataset",
    "new_tool_call_id",
    "scan_bytes",
    "scan_file",
    "scan_text",
    "scan_zip_entries",
]
