"""Low-interaction fake HTTP /admin login portal for local probe detection."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import inspect
from typing import Awaitable, Callable

from core.config import HoneypotConfig
from core.logging_utils import get_logger, redact_sensitive_text
from core.mitre import resolve_mitre
from core.models import HoneypotHit
from honeypot.fake_ssh import format_payload_preview

HitCallback = Callable[[HoneypotHit], None | Awaitable[None]]

logger = get_logger("sentinel.honeypot.http")

_FAKE_LOGIN_HTML = (
    "<!DOCTYPE html><html><head><title>Admin Portal</title></head>"
    "<body><h2>Gateway Administration Login</h2>"
    "<form method='POST' action='/admin'>"
    "<input name='username' placeholder='Username'/>"
    "<input name='password' type='password' placeholder='Password'/>"
    "<button type='submit'>Sign In</button></form></body></html>"
)


def _parse_http_head_and_body(raw: bytes) -> tuple[str, str, dict[str, str], str]:
    text = raw.decode("utf-8", errors="replace")
    head, _, body = text.partition("\r\n\r\n")
    lines = head.splitlines()
    request_line = lines[0] if lines else ""
    parts = request_line.split()
    method = parts[0].upper() if len(parts) >= 1 else "UNKNOWN"
    path = parts[1] if len(parts) >= 2 else "/"

    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return method, path, headers, body


def _build_http_response(method: str) -> bytes:
    if method == "POST":
        body = b'{"error":"Invalid credentials"}\n'
        status = "401 Unauthorized"
        ctype = "application/json"
    else:
        body = _FAKE_LOGIN_HTML.encode("utf-8")
        status = "200 OK"
        ctype = "text/html; charset=utf-8"

    headers = (
        f"HTTP/1.1 {status}\r\n"
        f"Content-Type: {ctype}\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n"
        "Server: nginx/1.24.0\r\n\r\n"
    ).encode("ascii")
    return headers + body


async def _read_http_request(
    reader: asyncio.StreamReader, max_bytes: int, timeout: float
) -> bytes:
    """Read HTTP headers and declared Content-Length body without stalling on keep-alive."""
    chunks = bytearray()
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    content_length: int | None = None
    body_start: int | None = None

    while len(chunks) < max_bytes:
        remaining_time = deadline - loop.time()
        if remaining_time <= 0:
            break
        try:
            piece = await asyncio.wait_for(
                reader.read(min(4096, max_bytes - len(chunks))),
                timeout=remaining_time,
            )
        except asyncio.TimeoutError:
            break
        if not piece:
            break
        chunks.extend(piece)

        if body_start is None:
            sep_idx = chunks.find(b"\r\n\r\n")
            if sep_idx != -1:
                body_start = sep_idx + 4
                _, _, headers, _ = _parse_http_head_and_body(bytes(chunks))
                try:
                    content_length = max(0, int(headers.get("content-length", "0")))
                except ValueError:
                    content_length = 0
        if body_start is not None and content_length is not None:
            if len(chunks) - body_start >= content_length:
                break

    return bytes(chunks[:max_bytes])


async def _handle_http_client(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    config: HoneypotConfig,
    bound_port: int,
    on_hit: HitCallback,
) -> None:
    peer = writer.get_extra_info("peername") or ("127.0.0.1", 0)
    src_ip, src_port = str(peer[0]), int(peer[1])
    captured = b""

    try:
        captured = await _read_http_request(
            reader, config.http_max_bytes, config.connection_timeout_seconds
        )
        method, path, headers, body = _parse_http_head_and_body(captured)
        response = _build_http_response(method)
        writer.write(response)
        await writer.drain()
    except OSError as exc:
        logger.debug("HTTP decoy socket error from %s:%d: %s", src_ip, src_port, exc)
        method, path, headers, body = ("UNKNOWN", "/", {}, "")
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except OSError:
            pass

    preview = redact_sensitive_text(format_payload_preview(captured))
    hit = HoneypotHit(
        timestamp=datetime.now(timezone.utc),
        service="http_fake",
        src_ip=src_ip,
        src_port=src_port,
        dest_port=bound_port,
        payload_preview=preview,
        bytes_received=len(captured),
        mitre=resolve_mitre(technique_id="T1595"),
        raw_data={
            "service": "http_fake",
            "method": method,
            "path": path,
            "user_agent": headers.get("user-agent", ""),
            "body_length": len(body),
        },
    )
    try:
        res = on_hit(hit)
        if inspect.isawaitable(res):
            await res
    except Exception as exc:
        logger.warning("Failed to record HTTP honeypot hit: %s", exc)


async def start_http_honeypot(
    host: str,
    port: int,
    config: HoneypotConfig,
    on_hit: HitCallback,
    max_concurrent: int = 64,
) -> asyncio.Server:
    """Start the local asyncio fake HTTP admin honeypot server."""
    limiter = asyncio.Semaphore(max(1, max_concurrent))

    async def client_cb(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if limiter.locked():
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
            return
        async with limiter:
            sock = writer.get_extra_info("sockname")
            actual_port = int(sock[1]) if sock else port
            await _handle_http_client(reader, writer, config, actual_port, on_hit)

    return await asyncio.start_server(client_cb, host=host, port=port)
