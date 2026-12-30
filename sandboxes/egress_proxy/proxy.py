"""Asyncio HTTP forward proxy & HTTPS CONNECT tunnel enforcing SSRF policy and JSONL logging."""

from __future__ import annotations

import asyncio
import json
import os
import signal
from contextlib import suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from adhiksha.schemas.enums import ExecutionMode
from adhiksha.security.ssrf_guard import DnsResolver, SSRFBlockedError, validate_url_ssrf

DEFAULT_PROXY_HOST = "0.0.0.0"
DEFAULT_PROXY_PORT = 3128
DEFAULT_EGRESS_LOG_PATH = "/var/log/egress/egress.jsonl"
_MAX_HEADER_BYTES = 65_536
_MAX_BODY_BYTES = 10_485_760
_RELAY_CHUNK_SIZE = 65_536
_CONNECT_TIMEOUT_S = 10.0
_HOP_BY_HOP_HEADERS = frozenset(
    {
        "proxy-connection",
        "proxy-authorization",
        "proxy-authenticate",
        "keep-alive",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "connection",
    }
)


def _format_host_for_url(host: str) -> str:
    clean = host.strip()
    if clean.startswith("[") and clean.endswith("]"):
        return clean
    if ":" in clean:
        return f"[{clean}]"
    return clean


def _parse_connect_authority(authority: str) -> tuple[str, int] | None:
    raw = authority.strip()
    if not raw:
        return None
    if raw.startswith("["):
        end = raw.find("]")
        if end == -1:
            return None
        host = raw[1:end]
        rest = raw[end + 1 :]
        if not rest:
            return host, 443
        if not rest.startswith(":"):
            return None
        port_str = rest[1:]
    elif ":" in raw:
        if raw.count(":") > 1:
            return None
        host, port_str = raw.rsplit(":", 1)
    else:
        return raw, 443
    try:
        port = int(port_str)
    except ValueError:
        return None
    if not host or not (1 <= port <= 65535):
        return None
    return host, port


def evaluate_target(
    method: str,
    target_host: str,
    target_port: int,
    *,
    scheme: str = "http",
    execution_mode: str | None = None,
    demo_phish_server_url: str | None = None,
    resolver: DnsResolver | None = None,
) -> tuple[bool, str | None, str | None]:
    """Validate proxy target via ssrf_guard; returns (allowed, resolved_ip, blocked_reason)."""
    del method  # Reserved for future method-specific egress policy.
    eff_mode = (execution_mode or os.getenv("EXECUTION_MODE", "live")).strip().lower()
    if eff_mode not in {"demo", "live"}:
        return False, None, f"invalid execution_mode '{eff_mode}'"
    eff_demo_url = (
        demo_phish_server_url
        if demo_phish_server_url is not None
        else os.getenv("DEMO_PHISH_SERVER_URL")
    )
    host_url = _format_host_for_url(target_host)
    candidate_url = f"{scheme.lower()}://{host_url}:{target_port}/"
    try:
        validation = validate_url_ssrf(
            candidate_url,
            execution_mode=ExecutionMode(eff_mode),
            demo_phish_server_url=eff_demo_url,
            resolver=resolver,
        )
    except SSRFBlockedError as exc:
        return False, None, exc.reason
    resolved_ip = validation.resolved_ips[0] if validation.resolved_ips else None
    return True, resolved_ip, None


def _append_egress_log(
    log_path: Path,
    *,
    method: str,
    host: str,
    port: int,
    resolved_ip: str | None,
    allowed: bool,
    blocked_reason: str | None,
    bytes_proxied: int,
) -> None:
    record: dict[str, Any] = {
        "timestamp_utc": datetime.now(UTC).isoformat(),
        "method": method,
        "host": host,
        "port": port,
        "resolved_ip": resolved_ip,
        "allowed": allowed,
        "blocked_reason": blocked_reason,
        "bytes_proxied": bytes_proxied,
    }
    line = json.dumps(record, separators=(",", ":"), ensure_ascii=True) + "\n"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(line)
        fh.flush()


async def _send_error(
    writer: asyncio.StreamWriter,
    status: str,
    message: str,
) -> None:
    body = (message + "\n").encode("utf-8", errors="replace")
    response = (
        f"HTTP/1.1 {status}\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n"
        f"\r\n"
    ).encode("ascii") + body
    writer.write(response)
    with suppress(OSError, ConnectionError):
        await writer.drain()


async def _pipe_stream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> int:
    total = 0
    try:
        while True:
            chunk = await reader.read(_RELAY_CHUNK_SIZE)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
            total += len(chunk)
    except (OSError, ConnectionError, asyncio.CancelledError):
        pass
    finally:
        if not writer.is_closing():
            with suppress(OSError, ConnectionError):
                if writer.can_write_eof():
                    writer.write_eof()
    return total


async def _relay_bidirectional(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    upstream_reader: asyncio.StreamReader,
    upstream_writer: asyncio.StreamWriter,
) -> int:
    t1 = asyncio.create_task(_pipe_stream(client_reader, upstream_writer))
    t2 = asyncio.create_task(_pipe_stream(upstream_reader, client_writer))
    done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.ALL_COMPLETED)
    for task in pending:
        task.cancel()
    total = 0
    for task in done:
        with suppress(Exception):
            total += int(task.result())
    return total


async def _handle_connect(
    target: str,
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    *,
    execution_mode: str,
    demo_phish_server_url: str | None,
    log_path: Path,
    resolver: DnsResolver | None,
) -> None:
    parsed = _parse_connect_authority(target)
    if parsed is None:
        _append_egress_log(
            log_path,
            method="CONNECT",
            host=target,
            port=0,
            resolved_ip=None,
            allowed=False,
            blocked_reason="invalid CONNECT authority",
            bytes_proxied=0,
        )
        await _send_error(client_writer, "400 Bad Request", "Invalid CONNECT authority")
        return

    host, port = parsed
    allowed, resolved_ip, blocked_reason = await asyncio.to_thread(
        evaluate_target,
        "CONNECT",
        host,
        port,
        scheme="https",
        execution_mode=execution_mode,
        demo_phish_server_url=demo_phish_server_url,
        resolver=resolver,
    )
    if not allowed or not resolved_ip:
        reason = blocked_reason or "no resolved IP"
        _append_egress_log(
            log_path,
            method="CONNECT",
            host=host,
            port=port,
            resolved_ip=resolved_ip,
            allowed=False,
            blocked_reason=reason,
            bytes_proxied=0,
        )
        await _send_error(client_writer, "403 Forbidden", f"SSRF_BLOCKED: {reason}")
        return

    bytes_proxied = 0
    upstream_writer: asyncio.StreamWriter | None = None
    try:
        upstream_reader, upstream_writer = await asyncio.wait_for(
            asyncio.open_connection(resolved_ip, port),
            timeout=_CONNECT_TIMEOUT_S,
        )
        client_writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await client_writer.drain()
        bytes_proxied = await _relay_bidirectional(
            client_reader, client_writer, upstream_reader, upstream_writer
        )
    except (OSError, TimeoutError) as exc:
        await _send_error(client_writer, "502 Bad Gateway", f"Upstream connect failed: {exc}")
    finally:
        if upstream_writer is not None and not upstream_writer.is_closing():
            upstream_writer.close()
            with suppress(OSError, ConnectionError):
                await upstream_writer.wait_closed()
        _append_egress_log(
            log_path,
            method="CONNECT",
            host=host,
            port=port,
            resolved_ip=resolved_ip,
            allowed=True,
            blocked_reason=None,
            bytes_proxied=bytes_proxied,
        )


async def _handle_http_forward(
    method: str,
    target_url: str,
    version: str,
    header_lines: list[bytes],
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    *,
    execution_mode: str,
    demo_phish_server_url: str | None,
    log_path: Path,
    resolver: DnsResolver | None,
) -> None:
    parsed = urlsplit(target_url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme not in {"http", "https"} or not host:
        _append_egress_log(
            log_path,
            method=method,
            host=target_url[:256],
            port=0,
            resolved_ip=None,
            allowed=False,
            blocked_reason=f"unsupported proxy target scheme '{scheme}'",
            bytes_proxied=0,
        )
        await _send_error(client_writer, "403 Forbidden", "Unsupported proxy URL scheme")
        return

    if parsed.username is not None or parsed.password is not None:
        _append_egress_log(
            log_path,
            method=method,
            host=host,
            port=0,
            resolved_ip=None,
            allowed=False,
            blocked_reason="embedded userinfo credentials disallowed",
            bytes_proxied=0,
        )
        await _send_error(client_writer, "403 Forbidden", "SSRF_BLOCKED: embedded credentials")
        return

    try:
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    except ValueError:
        await _send_error(client_writer, "400 Bad Request", "Invalid port")
        return

    allowed, resolved_ip, blocked_reason = await asyncio.to_thread(
        evaluate_target,
        method,
        host,
        port,
        scheme=scheme,
        execution_mode=execution_mode,
        demo_phish_server_url=demo_phish_server_url,
        resolver=resolver,
    )
    if not allowed or not resolved_ip:
        reason = blocked_reason or "no resolved IP"
        _append_egress_log(
            log_path,
            method=method,
            host=host,
            port=port,
            resolved_ip=resolved_ip,
            allowed=False,
            blocked_reason=reason,
            bytes_proxied=0,
        )
        await _send_error(client_writer, "403 Forbidden", f"SSRF_BLOCKED: {reason}")
        return

    if scheme == "https":
        _append_egress_log(
            log_path,
            method=method,
            host=host,
            port=port,
            resolved_ip=resolved_ip,
            allowed=False,
            blocked_reason="use CONNECT for https proxying",
            bytes_proxied=0,
        )
        await _send_error(client_writer, "400 Bad Request", "Use CONNECT for HTTPS targets")
        return

    origin_path = parsed.path or "/"
    if parsed.query:
        origin_path = f"{origin_path}?{parsed.query}"

    content_length = 0
    filtered_headers: list[bytes] = []
    for raw_line in header_lines:
        if b":" not in raw_line:
            continue
        name_b, val_b = raw_line.split(b":", 1)
        name_l = name_b.decode("latin-1").strip().lower()
        if name_l in _HOP_BY_HOP_HEADERS:
            continue
        if name_l == "content-length":
            with suppress(ValueError):
                content_length = max(0, int(val_b.decode("latin-1").strip()))
        filtered_headers.append(name_b + b":" + val_b)

    if content_length > _MAX_BODY_BYTES:
        _append_egress_log(
            log_path,
            method=method,
            host=host,
            port=port,
            resolved_ip=resolved_ip,
            allowed=False,
            blocked_reason=f"request body too large ({content_length} > {_MAX_BODY_BYTES})",
            bytes_proxied=0,
        )
        await _send_error(client_writer, "413 Content Too Large", "Request body exceeds proxy cap")
        return

    filtered_headers.append(b"Connection: close")
    outbound_head = (
        f"{method} {origin_path} {version}\r\n".encode("latin-1")
        + b"\r\n".join(filtered_headers)
        + b"\r\n\r\n"
    )

    bytes_proxied = 0
    upstream_writer: asyncio.StreamWriter | None = None
    try:
        upstream_reader, upstream_writer = await asyncio.wait_for(
            asyncio.open_connection(resolved_ip, port),
            timeout=_CONNECT_TIMEOUT_S,
        )
        upstream_writer.write(outbound_head)
        bytes_proxied += len(outbound_head)
        if content_length > 0:
            body_data = await client_reader.readexactly(content_length)
            upstream_writer.write(body_data)
            bytes_proxied += len(body_data)
        await upstream_writer.drain()
        bytes_proxied += await _pipe_stream(upstream_reader, client_writer)
    except (OSError, TimeoutError, asyncio.IncompleteReadError) as exc:
        await _send_error(client_writer, "502 Bad Gateway", f"Upstream request failed: {exc}")
    finally:
        if upstream_writer is not None and not upstream_writer.is_closing():
            upstream_writer.close()
            with suppress(OSError, ConnectionError):
                await upstream_writer.wait_closed()
        _append_egress_log(
            log_path,
            method=method,
            host=host,
            port=port,
            resolved_ip=resolved_ip,
            allowed=True,
            blocked_reason=None,
            bytes_proxied=bytes_proxied,
        )


async def _handle_client(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    *,
    execution_mode: str,
    demo_phish_server_url: str | None,
    log_path: Path,
    resolver: DnsResolver | None,
) -> None:
    try:
        header_block = await asyncio.wait_for(
            client_reader.readuntil(b"\r\n\r\n"),
            timeout=_CONNECT_TIMEOUT_S,
        )
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError, OSError):
        client_writer.close()
        with suppress(OSError, ConnectionError):
            await client_writer.wait_closed()
        return

    try:
        if len(header_block) > _MAX_HEADER_BYTES:
            await _send_error(client_writer, "431 Request Header Fields Too Large", "Headers too large")
            return

        lines = header_block[:-4].split(b"\r\n")
        if not lines:
            await _send_error(client_writer, "400 Bad Request", "Empty request")
            return
        request_line = lines[0].decode("latin-1", errors="replace").strip()
        parts = request_line.split(" ", 2)
        if len(parts) != 3:
            await _send_error(client_writer, "400 Bad Request", "Malformed request line")
            return
        method, target, version = parts[0].upper(), parts[1], parts[2]
        if method == "CONNECT":
            await _handle_connect(
                target,
                client_reader,
                client_writer,
                execution_mode=execution_mode,
                demo_phish_server_url=demo_phish_server_url,
                log_path=log_path,
                resolver=resolver,
            )
        else:
            await _handle_http_forward(
                method,
                target,
                version,
                lines[1:],
                client_reader,
                client_writer,
                execution_mode=execution_mode,
                demo_phish_server_url=demo_phish_server_url,
                log_path=log_path,
                resolver=resolver,
            )
    finally:
        if not client_writer.is_closing():
            client_writer.close()
            with suppress(OSError, ConnectionError):
                await client_writer.wait_closed()


async def create_proxy_server(
    host: str = DEFAULT_PROXY_HOST,
    port: int = DEFAULT_PROXY_PORT,
    *,
    execution_mode: str | None = None,
    demo_phish_server_url: str | None = None,
    egress_log_path: Path | str | None = None,
    resolver: DnsResolver | None = None,
) -> asyncio.Server:
    """Create and start an asyncio SSRF-enforcing HTTP/CONNECT egress proxy server."""
    eff_mode = (execution_mode or os.getenv("EXECUTION_MODE", "live")).strip().lower()
    eff_demo_url = (
        demo_phish_server_url
        if demo_phish_server_url is not None
        else os.getenv("DEMO_PHISH_SERVER_URL")
    )
    eff_log_path = Path(egress_log_path or os.getenv("EGRESS_LOG_PATH", DEFAULT_EGRESS_LOG_PATH))

    async def _callback(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await _handle_client(
            reader,
            writer,
            execution_mode=eff_mode,
            demo_phish_server_url=eff_demo_url,
            log_path=eff_log_path,
            resolver=resolver,
        )

    return await asyncio.start_server(_callback, host=host, port=port, limit=_MAX_HEADER_BYTES)


async def _serve_forever() -> None:
    host = os.getenv("PROXY_HOST", DEFAULT_PROXY_HOST)
    port = int(os.getenv("PROXY_PORT", str(DEFAULT_PROXY_PORT)))
    server = await create_proxy_server(host=host, port=port)

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with suppress(NotImplementedError):
            loop.add_signal_handler(sig, stop_event.set)

    async with server:
        await stop_event.wait()


def main() -> None:
    asyncio.run(_serve_forever())


if __name__ == "__main__":
    main()
