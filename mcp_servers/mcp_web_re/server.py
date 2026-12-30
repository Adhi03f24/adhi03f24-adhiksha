"""FastMCP server exposing 5 SSRF-guarded web reverse-engineering tools (port 8102)."""

from __future__ import annotations

import argparse
import re
import time
from typing import Any

import httpx
from mcp.server.fastmcp import FastMCP

from adhiksha.schemas.enums import ProviderMode
from adhiksha.security.ssrf_guard import SSRFBlockedError
from mcp_servers.common.envelope import ToolEnvelope, build_envelope, error_envelope
from mcp_servers.common.yara_engine import compute_structural_fingerprint, scan_text
from mcp_servers.mcp_web_re.js_analyzer import analyze_js_bundles
from mcp_servers.mcp_web_re.playwright_runner import (
    SandboxUnavailableError,
    detonate_url,
    get_active_overrides,
)
from mcp_servers.mcp_web_re.tls_and_favicon import (
    FaviconFetchError,
    compute_favicon_mmh3,
    extract_tls_certificate,
)

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8102
_HTML_TAG_RE = re.compile(r"<\s*([a-zA-Z][a-zA-Z0-9-]*)\b")
_FORM_TAG_RE = re.compile(r"<form\b[^>]*>", re.IGNORECASE)
_ACTION_ATTR_RE = re.compile(r"""\baction\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_METHOD_ATTR_RE = re.compile(r"""\bmethod\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_EXFIL_PATH_RE = re.compile(r"""/(?:api|exfil|submit|collect|otp|kyc)[A-Za-z0-9/_-]*""", re.IGNORECASE)


def _validate_execution_mode(execution_mode: str) -> str | None:
    normalized = execution_mode.strip().lower()
    return normalized if normalized in {"demo", "live"} else None


def _register_tools(server: FastMCP) -> None:
    @server.tool()
    async def web_detonate_url_sandbox(
        url: str,
        execution_mode: str = "demo",
        wait_after_load_ms: int = 3000,
        viewport_w: int = 1280,
        viewport_h: int = 800,
    ) -> ToolEnvelope:
        """Detonate a URL in an isolated sandbox (fail-closed live mode; safe static demo mode)."""
        started = time.monotonic()
        tool_name = "web_detonate_url_sandbox"
        mode = _validate_execution_mode(execution_mode)
        if mode is None:
            return error_envelope(
                tool_name=tool_name,
                error_code="INVALID_EXECUTION_MODE",
                message=f"Unsupported execution_mode: '{execution_mode}' (expected 'demo' or 'live')",
                provider_mode=ProviderMode.UNCONFIGURED,
                started_at=started,
                tainted=True,
            )
        try:
            data, warnings, provider_mode = await detonate_url(
                url,
                execution_mode=mode,
                wait_after_load_ms=wait_after_load_ms,
                viewport_w=viewport_w,
                viewport_h=viewport_h,
            )
            return build_envelope(
                tool_name=tool_name,
                data=data,
                provider_mode=provider_mode,
                tainted=True,
                started_at=started,
                warnings=warnings,
            )
        except SSRFBlockedError as exc:
            return error_envelope(
                tool_name=tool_name,
                error_code=exc.error_code,
                message=str(exc),
                provider_mode=ProviderMode.DEMO_FIXTURE if mode == "demo" else ProviderMode.LIVE,
                started_at=started,
                tainted=True,
            )
        except SandboxUnavailableError as exc:
            return error_envelope(
                tool_name=tool_name,
                error_code=exc.error_code,
                message=str(exc),
                provider_mode=ProviderMode.UNCONFIGURED,
                started_at=started,
                tainted=True,
            )
        except FaviconFetchError as exc:
            return error_envelope(
                tool_name=tool_name,
                error_code=exc.error_code,
                message=str(exc),
                provider_mode=ProviderMode.DEMO_FIXTURE if mode == "demo" else ProviderMode.LIVE,
                started_at=started,
                tainted=True,
            )
        except httpx.HTTPError as exc:
            return error_envelope(
                tool_name=tool_name,
                error_code="HTTP_FETCH_ERROR",
                message=f"HTTP fetch failed: {type(exc).__name__}: {exc}",
                provider_mode=ProviderMode.DEMO_FIXTURE if mode == "demo" else ProviderMode.LIVE,
                started_at=started,
                tainted=True,
            )
        except Exception as exc:
            return error_envelope(
                tool_name=tool_name,
                error_code="DETONATION_ERROR",
                message=f"{type(exc).__name__}: {exc}",
                provider_mode=ProviderMode.UNCONFIGURED,
                started_at=started,
                tainted=True,
            )

    @server.tool()
    async def web_extract_tls_certificate(
        url: str,
        execution_mode: str = "demo",
    ) -> ToolEnvelope:
        """Perform SSRF-guarded non-HTTP TLS handshake and parse X.509 certificate metadata."""
        started = time.monotonic()
        tool_name = "web_extract_tls_certificate"
        mode = _validate_execution_mode(execution_mode)
        if mode is None:
            return error_envelope(
                tool_name=tool_name,
                error_code="INVALID_EXECUTION_MODE",
                message=f"Unsupported execution_mode: '{execution_mode}'",
                provider_mode=ProviderMode.UNCONFIGURED,
                started_at=started,
                tainted=True,
            )
        overrides = get_active_overrides()
        try:
            data, warnings, provider_mode = await extract_tls_certificate(
                url,
                execution_mode=mode,
                demo_phish_server_url=overrides.demo_phish_server_url,
                resolver=overrides.resolver,
                tls_fetcher=overrides.tls_fetcher,
            )
            return build_envelope(
                tool_name=tool_name,
                data=data,
                provider_mode=provider_mode,
                tainted=True,
                started_at=started,
                warnings=warnings,
            )
        except SSRFBlockedError as exc:
            return error_envelope(
                tool_name=tool_name,
                error_code=exc.error_code,
                message=str(exc),
                provider_mode=ProviderMode.DEMO_FIXTURE if mode == "demo" else ProviderMode.LIVE,
                started_at=started,
                tainted=True,
            )
        except Exception as exc:
            return error_envelope(
                tool_name=tool_name,
                error_code="TLS_EXTRACT_ERROR",
                message=f"{type(exc).__name__}: {exc}",
                provider_mode=ProviderMode.UNCONFIGURED,
                started_at=started,
                tainted=True,
            )

    @server.tool()
    async def web_compute_favicon_mmh3(
        url: str,
        execution_mode: str = "demo",
    ) -> ToolEnvelope:
        """Fetch favicon (2 MB cap, SSRF checked per redirect) and compute Shodan-compatible MMH3."""
        started = time.monotonic()
        tool_name = "web_compute_favicon_mmh3"
        mode = _validate_execution_mode(execution_mode)
        if mode is None:
            return error_envelope(
                tool_name=tool_name,
                error_code="INVALID_EXECUTION_MODE",
                message=f"Unsupported execution_mode: '{execution_mode}'",
                provider_mode=ProviderMode.UNCONFIGURED,
                started_at=started,
                tainted=True,
            )
        overrides = get_active_overrides()
        try:
            data, warnings, provider_mode = await compute_favicon_mmh3(
                url,
                execution_mode=mode,
                demo_phish_server_url=overrides.demo_phish_server_url,
                resolver=overrides.resolver,
                http_transport=overrides.http_transport,
            )
            return build_envelope(
                tool_name=tool_name,
                data=data,
                provider_mode=provider_mode,
                tainted=True,
                started_at=started,
                warnings=warnings,
            )
        except SSRFBlockedError as exc:
            return error_envelope(
                tool_name=tool_name,
                error_code=exc.error_code,
                message=str(exc),
                provider_mode=ProviderMode.DEMO_FIXTURE if mode == "demo" else ProviderMode.LIVE,
                started_at=started,
                tainted=True,
            )
        except FaviconFetchError as exc:
            return error_envelope(
                tool_name=tool_name,
                error_code=exc.error_code,
                message=str(exc),
                provider_mode=ProviderMode.DEMO_FIXTURE if mode == "demo" else ProviderMode.LIVE,
                started_at=started,
                tainted=True,
            )
        except httpx.HTTPError as exc:
            return error_envelope(
                tool_name=tool_name,
                error_code="HTTP_FETCH_ERROR",
                message=f"HTTP fetch failed: {type(exc).__name__}: {exc}",
                provider_mode=ProviderMode.DEMO_FIXTURE if mode == "demo" else ProviderMode.LIVE,
                started_at=started,
                tainted=True,
            )
        except Exception as exc:
            return error_envelope(
                tool_name=tool_name,
                error_code="FAVICON_HASH_ERROR",
                message=f"{type(exc).__name__}: {exc}",
                provider_mode=ProviderMode.UNCONFIGURED,
                started_at=started,
                tainted=True,
            )

    @server.tool()
    def web_analyze_js_bundles(
        scripts: list[dict[str, str]],
        max_bytes_per_script: int = 524288,
    ) -> ToolEnvelope:
        """Statically analyze JS bundles (depth-1 atob decode, secret masking; NEVER eval)."""
        started = time.monotonic()
        tool_name = "web_analyze_js_bundles"
        try:
            data = analyze_js_bundles(scripts, max_bytes_per_script=max_bytes_per_script)
            return build_envelope(
                tool_name=tool_name,
                data=data,
                provider_mode=ProviderMode.LIVE,
                tainted=True,
                started_at=started,
            )
        except Exception as exc:
            return error_envelope(
                tool_name=tool_name,
                error_code="JS_ANALYSIS_ERROR",
                message=f"{type(exc).__name__}: {exc}",
                provider_mode=ProviderMode.LIVE,
                started_at=started,
                tainted=True,
            )

    @server.tool()
    def web_scan_yara_and_dom_fingerprint(
        dom_text: str,
        headers_json: dict[str, str],
        script_urls: list[str],
    ) -> ToolEnvelope:
        """Scan DOM text, headers, and script URLs with YARA and compute structural fingerprints."""
        started = time.monotonic()
        tool_name = "web_scan_yara_and_dom_fingerprint"
        try:
            headers_text = "\n".join(f"{k}: {v}" for k, v in sorted(headers_json.items()))
            scripts_text = "\n".join(script_urls)
            combined = f"{dom_text}\n{headers_text}\n{scripts_text}"
            yara_matches = scan_text(combined)

            html_tags = [m.group(1).lower() for m in _HTML_TAG_RE.finditer(dom_text)]
            dom_tokens: list[str] = [f"tag:{tag}" for tag in html_tags]
            dom_tokens.extend(f"hdr:{k.lower()}" for k in headers_json)
            dom_tokens.extend(f"src:{u.strip()}" for u in script_urls if u and u.strip())
            if not html_tags and dom_text.strip():
                dom_tokens.extend(
                    f"tok:{tok.lower()}" for tok in re.findall(r"[a-zA-Z0-9_/-]{4,40}", dom_text)[:200]
                )
            dom_structure_hash = compute_structural_fingerprint(dom_tokens)

            form_tokens: list[str] = []
            for form_tag in _FORM_TAG_RE.findall(dom_text):
                action_m = _ACTION_ATTR_RE.search(form_tag)
                method_m = _METHOD_ATTR_RE.search(form_tag)
                action = action_m.group(1).strip() if action_m else ""
                method = method_m.group(1).strip().upper() if method_m else "GET"
                form_tokens.append(f"form:{method}:{action}")
            for exfil_path in _EXFIL_PATH_RE.findall(dom_text):
                form_tokens.append(f"path:{exfil_path.lower()}")
            form_action_signature = compute_structural_fingerprint(form_tokens)

            data: dict[str, Any] = {
                "yara_matches": yara_matches,
                "dom_structure_hash_sha256": dom_structure_hash,
                "form_action_signature": form_action_signature,
            }
            return build_envelope(
                tool_name=tool_name,
                data=data,
                provider_mode=ProviderMode.LIVE,
                tainted=True,
                started_at=started,
            )
        except Exception as exc:
            return error_envelope(
                tool_name=tool_name,
                error_code="YARA_DOM_SCAN_ERROR",
                message=f"{type(exc).__name__}: {exc}",
                provider_mode=ProviderMode.LIVE,
                started_at=started,
                tainted=True,
            )


def create_server(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT) -> FastMCP:
    """Create and configure the mcp-web-re FastMCP server instance."""
    server = FastMCP("mcp-web-re", stateless_http=True, host=host, port=port)
    _register_tools(server)
    return server


mcp = create_server()


def main() -> None:
    parser = argparse.ArgumentParser(description="ADHIKSHA mcp-web-re FastMCP server")
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http"],
        default="stdio",
        help="MCP transport mode",
    )
    parser.add_argument("--host", default=DEFAULT_HOST, help="Bind host for streamable-http")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Bind port for streamable-http")
    args = parser.parse_args()

    mcp.settings.host = args.host
    mcp.settings.port = args.port
    mcp.run(transport=args.transport)


if __name__ == "__main__":
    main()
