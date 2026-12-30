"""Unit tests for DNS-resolving SSRF guard and Safe Demo port-8090 allowlist."""

from __future__ import annotations

import pytest

from adhiksha.schemas.enums import ExecutionMode
from adhiksha.security.ssrf_guard import (
    SSRFBlockedError,
    build_demo_allowlist,
    is_ip_blocked,
    validate_url_ssrf,
)


@pytest.mark.parametrize(
    "ip_str",
    [
        "127.0.0.1",
        "127.255.255.1",
        "10.0.0.1",
        "172.16.0.5",
        "192.168.1.10",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "::",
        "fe80::1",
        "fe80::1%eth0",
        "fc00::1",
        "fd12:3456::1",
        "::ffff:127.0.0.1",
        "::ffff:7f00:1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.1",
        "2130706433",  # decimal 127.0.0.1
        "0x7f000001",  # hex 127.0.0.1
        "0177.0.0.1",  # octal 127.0.0.1
        "127.1",  # short 127.0.0.1
    ],
)
def test_is_ip_blocked_rejects_private_metadata_and_obfuscated_ips(ip_str: str) -> None:
    blocked, reason = is_ip_blocked(ip_str)
    assert blocked is True
    assert reason is not None


def test_is_ip_blocked_allows_public_ips() -> None:
    for ip_str in ("8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"):
        blocked, reason = is_ip_blocked(ip_str)
        assert blocked is False, f"{ip_str} unexpectedly blocked: {reason}"
        assert reason is None


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "ftp://example.com/file",
        "javascript:alert(1)",
        "data:text/html,hi",
        "http://user:pass@93.184.216.34/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://metadata.goog/",
        "http://169.254.169.254/latest/meta-data/",
        "http://2130706433/",
        "http://0x7f000001/",
        "http://0177.0.0.1/",
        "http://127.1/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:169.254.169.254]/",
        "http://127.0.0.1:8090/echallan-pay",
        "http://demo-phish:8090/echallan-pay",
        "http://localhost:8090/kseb-kyc",
    ],
)
def test_validate_url_ssrf_blocks_in_live_mode(url: str) -> None:
    with pytest.raises(SSRFBlockedError) as exc_info:
        validate_url_ssrf(
            url,
            execution_mode=ExecutionMode.LIVE,
            resolver=lambda host, port: ["172.18.0.5"] if host == "demo-phish" else ["93.184.216.34"],
        )
    assert exc_info.value.error_code == "SSRF_BLOCKED"


def test_demo_mode_allowlist_is_strictly_port_8090_http() -> None:
    allowlist = build_demo_allowlist("http://demo-phish:8090")
    assert ("http", "demo-phish", 8090) in allowlist
    assert ("http", "127.0.0.1", 8090) in allowlist
    assert ("http", "localhost", 8090) in allowlist

    for allowed_url in (
        "http://demo-phish:8090/echallan-pay",
        "http://127.0.0.1:8090/kseb-kyc",
        "http://localhost:8090/echallan-redirect",
    ):
        res = validate_url_ssrf(
            allowed_url,
            execution_mode=ExecutionMode.DEMO,
            demo_phish_server_url="http://demo-phish:8090",
            resolver=lambda host, port: ["172.18.0.9"] if host == "demo-phish" else ["127.0.0.1"],
        )
        assert res.allowed_via_demo_allowlist is True

    # Non-8090 ports and non-HTTP schemes stay blocked even in demo mode.
    for blocked_url in (
        "http://127.0.0.1:22/",
        "http://127.0.0.1:5432/",
        "http://127.0.0.1:6379/",
        "http://127.0.0.1:8000/",
        "https://127.0.0.1:8090/",
        "http://demo-phish:8000/",
        "http://2130706433:8090/",
        "http://[::ffff:127.0.0.1]:8090/",
    ):
        with pytest.raises(SSRFBlockedError):
            validate_url_ssrf(blocked_url, execution_mode=ExecutionMode.DEMO)


def test_dns_rebinding_and_dual_stack_blocked() -> None:
    # Even if one returned IP is public, a single internal IP must fail validation.
    with pytest.raises(SSRFBlockedError):
        validate_url_ssrf(
            "https://rebind.example.com/",
            execution_mode=ExecutionMode.LIVE,
            resolver=lambda host, port: ["93.184.216.34", "169.254.169.254"],
        )

    # Demo allowlist host resolving to metadata link-local IP must also be blocked.
    with pytest.raises(SSRFBlockedError):
        validate_url_ssrf(
            "http://demo-phish:8090/",
            execution_mode=ExecutionMode.DEMO,
            resolver=lambda host, port: ["169.254.169.254"],
        )

    ok = validate_url_ssrf(
        "https://example.com/path",
        execution_mode=ExecutionMode.LIVE,
        resolver=lambda host, port: ["93.184.216.34"],
    )
    assert ok.allowed_via_demo_allowlist is False
    assert ok.resolved_ips == ("93.184.216.34",)
