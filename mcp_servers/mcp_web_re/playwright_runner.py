"""Isolated web detonation runner (fail-closed live mode, safe static httpx demo fallback)."""

from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import os
import re
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from adhiksha.schemas.enums import ExecutionMode, ProviderMode
from adhiksha.security.ssrf_guard import (
    DnsResolver,
    SSRFBlockedError,
    is_ip_blocked,
    validate_url_ssrf,
)
from mcp_servers.mcp_web_re.tls_and_favicon import (
    MAX_DETONATION_HTML_BYTES,
    MAX_REDIRECT_HOPS,
    TlsCertFetcher,
    safe_http_get_with_redirects,
)

_MAX_DOM_TEXT_EXCERPT_CHARS = 4000
_WHITESPACE_RE = re.compile(r"\s+")
_METADATA_HOSTS = frozenset(
    {"metadata.google.internal", "metadata.goog", "metadata.azure.internal"}
)


class SandboxUnavailableError(RuntimeError):
    """Raised when live URL detonation cannot access an isolated sandbox."""

    error_code: str = "SANDBOX_UNAVAILABLE"

    def __init__(self, message: str) -> None:
        super().__init__(message)


@dataclass(frozen=True)
class WebREOverrides:
    """Context-scoped runtime overrides for deterministic offline integration tests."""

    http_transport: httpx.AsyncBaseTransport | None = None
    resolver: DnsResolver | None = None
    tls_fetcher: TlsCertFetcher | None = None
    demo_phish_server_url: str | None = None


_OVERRIDES: ContextVar[WebREOverrides | None] = ContextVar("web_re_overrides", default=None)


def get_active_overrides() -> WebREOverrides:
    return _OVERRIDES.get() or WebREOverrides()


@contextmanager
def web_re_overrides(
    *,
    http_transport: httpx.AsyncBaseTransport | None = None,
    resolver: DnsResolver | None = None,
    tls_fetcher: TlsCertFetcher | None = None,
    demo_phish_server_url: str | None = None,
) -> Iterator[None]:
    """Temporarily inject transport/DNS/TLS hooks for offline MCP session testing."""
    token = _OVERRIDES.set(
        WebREOverrides(
            http_transport=http_transport,
            resolver=resolver,
            tls_fetcher=tls_fetcher,
            demo_phish_server_url=demo_phish_server_url,
        )
    )
    try:
        yield
    finally:
        _OVERRIDES.reset(token)


class _SafeDOMParser(HTMLParser):
    """Stdlib HTMLParser extracting title, text, scripts, and forms without executing JS."""

    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self._in_title = False
        self._in_script = False
        self._in_style = False
        self._current_script_is_inline = False
        self._script_buf: list[str] = []
        self._title_parts: list[str] = []
        self._text_parts: list[str] = []
        self.script_urls: list[str] = []
        self.inline_scripts: list[dict[str, str]] = []
        self.forms: list[dict[str, Any]] = []
        self._active_form: dict[str, Any] | None = None
        self._seen_script_urls: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lower = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if lower == "title":
            self._in_title = True
        elif lower == "style":
            self._in_style = True
        elif lower == "script":
            self._in_script = True
            src = attr_map.get("src", "").strip()
            if src:
                self._current_script_is_inline = False
                resolved = urljoin(self.base_url, src)
                if resolved not in self._seen_script_urls:
                    self._seen_script_urls.add(resolved)
                    self.script_urls.append(resolved)
            else:
                self._current_script_is_inline = True
                self._script_buf = []
        elif lower == "form":
            action = attr_map.get("action", "").strip()
            resolved_action = urljoin(self.base_url, action) if action else self.base_url
            method = (attr_map.get("method", "GET").strip() or "GET").upper()
            self._active_form = {
                "url": resolved_action,
                "method": method,
                "status": 0,
                "post_field_names": [],
            }
        elif lower in {"input", "select", "textarea"} and self._active_form is not None:
            field_name = attr_map.get("name", "").strip()
            if field_name and field_name not in self._active_form["post_field_names"]:
                self._active_form["post_field_names"].append(field_name)

    def handle_endtag(self, tag: str) -> None:
        lower = tag.lower()
        if lower == "title":
            self._in_title = False
        elif lower == "style":
            self._in_style = False
        elif lower == "script":
            if self._in_script and self._current_script_is_inline:
                code = "".join(self._script_buf).strip()
                if code:
                    idx = len(self.inline_scripts)
                    self.inline_scripts.append(
                        {"script_url": f"{self.base_url}#inline-{idx}", "content": code}
                    )
            self._in_script = False
            self._current_script_is_inline = False
            self._script_buf = []
        elif lower == "form" and self._active_form is not None:
            self.forms.append(self._active_form)
            self._active_form = None

    def handle_data(self, data: str) -> None:
        if self._in_script:
            if self._current_script_is_inline:
                self._script_buf.append(data)
            return
        if self._in_style:
            return
        if self._in_title:
            self._title_parts.append(data)
        self._text_parts.append(data)

    @property
    def page_title(self) -> str:
        return _WHITESPACE_RE.sub(" ", "".join(self._title_parts)).strip()

    @property
    def dom_text_excerpt(self) -> str:
        collapsed = _WHITESPACE_RE.sub(" ", " ".join(self._text_parts)).strip()
        return collapsed[:_MAX_DOM_TEXT_EXCERPT_CHARS]


def is_playwright_sandbox_available() -> bool:
    """Return True only when explicitly inside an enabled sandbox with Playwright installed."""
    sandbox_flag = os.getenv("WEB_SANDBOX_ENABLED", "").strip().lower()
    if sandbox_flag not in {"1", "true", "yes"}:
        return False
    return importlib.util.find_spec("playwright") is not None


def _offline_ssrf_precheck(url: str) -> None:
    """Check scheme, userinfo, metadata hostnames, and IP literals without performing DNS."""
    if not isinstance(url, str) or not url.strip():
        raise SSRFBlockedError(str(url), "empty URL")
    parsed = urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise SSRFBlockedError(url, f"disallowed scheme '{scheme}'")
    if parsed.username is not None or parsed.password is not None:
        raise SSRFBlockedError(url, "embedded userinfo credentials disallowed")
    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        raise SSRFBlockedError(url, "missing hostname")
    if hostname in _METADATA_HOSTS:
        raise SSRFBlockedError(url, f"cloud metadata hostname '{hostname}' blocked")
    if hostname == "localhost" or hostname.endswith(".localhost"):
        raise SSRFBlockedError(url, f"loopback hostname '{hostname}' blocked")
    blocked, reason = is_ip_blocked(hostname)
    if blocked and reason != "invalid_ip_literal":
        raise SSRFBlockedError(url, f"blocked IP literal {hostname} ({reason})")


async def _run_playwright_detonation(
    url: str,
    *,
    execution_mode: str,
    wait_after_load_ms: int,
    viewport_w: int,
    viewport_h: int,
    demo_phish_server_url: str | None,
    resolver: DnsResolver | None,
) -> tuple[dict[str, Any], list[str]]:
    """Execute isolated headless Chromium detonation inside an enabled sandbox container."""
    from playwright.async_api import async_playwright

    clamped_wait = max(0, min(wait_after_load_ms, 15_000))
    clamped_w = max(320, min(viewport_w, 3840))
    clamped_h = max(240, min(viewport_h, 2160))

    proxy_url = os.getenv("HTTPS_PROXY") or os.getenv("HTTP_PROXY") or ""
    launch_kwargs: dict[str, Any] = {
        "headless": True,
        "args": [
            "--no-sandbox",
            "--disable-setuid-sandbox",
            "--disable-dev-shm-usage",
            "--disable-gpu",
        ],
    }
    if proxy_url:
        launch_kwargs["proxy"] = {"server": proxy_url}

    redirect_chain: list[dict[str, Any]] = []
    intercepted_xhr: list[dict[str, Any]] = []
    egress_hosts: list[str] = []
    seen_hosts: set[str] = set()
    warnings: list[str] = []
    screenshot_path: str | None = None

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(**launch_kwargs)
        try:
            context = await browser.new_context(
                viewport={"width": clamped_w, "height": clamped_h},
                ignore_https_errors=True,
                accept_downloads=False,
            )
            page = await context.new_page()

            async def _route_guard(route: Any) -> None:
                req_url = str(route.request.url)
                try:
                    val = await asyncio.to_thread(
                        validate_url_ssrf,
                        req_url,
                        execution_mode=ExecutionMode(execution_mode.lower()),
                        demo_phish_server_url=demo_phish_server_url,
                        resolver=resolver,
                    )
                except SSRFBlockedError:
                    warnings.append(f"blocked_subresource_ssrf:{req_url[:120]}")
                    await route.abort("blockedbyclient")
                    return
                if val.hostname not in seen_hosts:
                    seen_hosts.add(val.hostname)
                    egress_hosts.append(val.hostname)
                await route.continue_()

            await page.route("**/*", _route_guard)

            def _on_response(resp: Any) -> None:
                req = resp.request
                rtype = getattr(req, "resource_type", "")
                if rtype in {"xhr", "fetch"}:
                    intercepted_xhr.append(
                        {
                            "url": str(resp.url),
                            "method": str(req.method),
                            "status": int(resp.status),
                            "post_field_names": [],
                        }
                    )
                if rtype == "document":
                    parsed_host = (urlsplit(str(resp.url)).hostname or "").lower()
                    if parsed_host and parsed_host not in seen_hosts:
                        seen_hosts.add(parsed_host)
                        egress_hosts.append(parsed_host)
                    redirect_chain.append(
                        {
                            "hop_index": len(redirect_chain),
                            "url": str(resp.url),
                            "status_code": int(resp.status),
                            "location": resp.headers.get("location"),
                            "remote_ip": None,
                            "headers_subset": {
                                k.lower(): str(v)[:256]
                                for k, v in resp.headers.items()
                                if k.lower() in {"content-type", "location", "server"}
                            },
                        }
                    )

            page.on("response", _on_response)
            nav_resp = await page.goto(url, wait_until="domcontentloaded", timeout=25_000)
            if clamped_wait > 0:
                await page.wait_for_timeout(clamped_wait)

            final_url = str(page.url)
            http_status = int(nav_resp.status) if nav_resp is not None else 0
            html_content = await page.content()
            dom_bytes = html_content.encode("utf-8", errors="replace")
            dom_sha256 = hashlib.sha256(dom_bytes).hexdigest()

            parser = _SafeDOMParser(final_url)
            parser.feed(html_content)
            for form_entry in parser.forms:
                intercepted_xhr.append(form_entry)

            shot_fd, shot_name = tempfile.mkstemp(prefix="adhiksha_shot_", suffix=".png")
            os.close(shot_fd)
            await page.screenshot(path=shot_name, full_page=False, timeout=10_000)
            screenshot_path = str(Path(shot_name))

            container_id = os.getenv("HOSTNAME", "playwright")[:12] or "playwright"
            data = {
                "final_url": final_url,
                "http_status": http_status,
                "redirect_chain": redirect_chain,
                "page_title": parser.page_title,
                "dom_text_excerpt": parser.dom_text_excerpt,
                "dom_html_b64_ref": f"sha256:{dom_sha256}",
                "dom_html_sha256": dom_sha256,
                "screenshot_png_path": screenshot_path,
                "intercepted_xhr": intercepted_xhr,
                "script_urls": parser.script_urls,
                "inline_scripts": parser.inline_scripts,
                "egress_hosts_logged": egress_hosts,
                "container_id_prefix": container_id,
            }
            return data, warnings
        finally:
            await browser.close()


async def detonate_url(
    url: str,
    *,
    execution_mode: str = "demo",
    wait_after_load_ms: int = 3000,
    viewport_w: int = 1280,
    viewport_h: int = 800,
    max_hops: int = MAX_REDIRECT_HOPS,
    demo_phish_server_url: str | None = None,
    resolver: DnsResolver | None = None,
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[dict[str, Any], list[str], ProviderMode]:
    """Detonate URL in isolated sandbox (fail-closed live mode; safe static httpx demo mode)."""
    mode = ExecutionMode(execution_mode.lower())
    overrides = get_active_overrides()
    eff_transport = http_transport if http_transport is not None else overrides.http_transport
    eff_resolver = resolver if resolver is not None else overrides.resolver
    eff_demo_url = (
        demo_phish_server_url
        if demo_phish_server_url is not None
        else overrides.demo_phish_server_url
    )

    sandbox_ready = is_playwright_sandbox_available()

    if mode == ExecutionMode.LIVE:
        if not sandbox_ready:
            # Perform zero-DNS offline SSRF checks so obvious SSRF targets still return SSRF_BLOCKED.
            _offline_ssrf_precheck(url)
            raise SandboxUnavailableError(
                "Isolated Docker/Playwright sandbox is unavailable; refusing live host fetch."
            )
        await asyncio.to_thread(
            validate_url_ssrf,
            url,
            execution_mode=mode,
            demo_phish_server_url=eff_demo_url,
            resolver=eff_resolver,
        )
        data, warnings = await _run_playwright_detonation(
            url,
            execution_mode=mode.value,
            wait_after_load_ms=wait_after_load_ms,
            viewport_w=viewport_w,
            viewport_h=viewport_h,
            demo_phish_server_url=eff_demo_url,
            resolver=eff_resolver,
        )
        return data, warnings, ProviderMode.LIVE

    # DEMO mode: use Playwright only if explicitly enabled AND no offline transport was injected.
    if sandbox_ready and eff_transport is None:
        await asyncio.to_thread(
            validate_url_ssrf,
            url,
            execution_mode=mode,
            demo_phish_server_url=eff_demo_url,
            resolver=eff_resolver,
        )
        data, warnings = await _run_playwright_detonation(
            url,
            execution_mode=mode.value,
            wait_after_load_ms=wait_after_load_ms,
            viewport_w=viewport_w,
            viewport_h=viewport_h,
            demo_phish_server_url=eff_demo_url,
            resolver=eff_resolver,
        )
        return data, warnings, ProviderMode.DEMO_FIXTURE

    # Safe static httpx fallback for allowlisted local demo server (never executes JS).
    resp = await safe_http_get_with_redirects(
        url,
        execution_mode=mode.value,
        max_bytes=MAX_DETONATION_HTML_BYTES,
        max_hops=max_hops,
        timeout_s=15.0,
        demo_phish_server_url=eff_demo_url,
        resolver=eff_resolver,
        http_transport=eff_transport,
    )
    html_sha256 = hashlib.sha256(resp.body).hexdigest()
    html_text = resp.body.decode("utf-8", errors="replace")
    parser = _SafeDOMParser(resp.final_url)
    parser.feed(html_text)

    data = {
        "final_url": resp.final_url,
        "http_status": resp.status_code,
        "redirect_chain": resp.redirect_chain,
        "page_title": parser.page_title,
        "dom_text_excerpt": parser.dom_text_excerpt,
        "dom_html_b64_ref": f"sha256:{html_sha256}",
        "dom_html_sha256": html_sha256,
        "screenshot_png_path": None,
        "intercepted_xhr": parser.forms,
        "script_urls": parser.script_urls,
        "inline_scripts": parser.inline_scripts,
        "egress_hosts_logged": resp.egress_hosts_logged,
        "container_id_prefix": "static_demo",
    }
    warnings = ["static_httpx_demo_fallback_no_js_executed"]
    return data, warnings, ProviderMode.DEMO_FIXTURE
