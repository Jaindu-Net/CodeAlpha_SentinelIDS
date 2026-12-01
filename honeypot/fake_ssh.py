"""Low-interaction fake SSH banner listener for local probe detection."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import inspect
from typing import Awaitable, Callable

from core.config import HoneypotConfig
from core.logging_utils import get_logger
from core.mitre import resolve_mitre
from core.models import HoneypotHit

logger = get_logger("sentinel.honeypot.ssh")

SSH_BANNER = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"
HitCallback = Callable[[HoneypotHit], None | Awaitable[None]]


async def _emit_hit(on_hit: HitCallback, hit: HoneypotHit) -> None:
    res = on_hit(hit)
    if inspect.isawaitable(res):
        await res


def format_payload_preview(data: bytes, max_chars: int = 256) -> str:
    """Render printable ASCII summary of captured probe bytes safely."""
    if not data:
        return ""
    decoded = data.decode("utf-8", errors="replace")
    cleaned = "".join(ch if (32 <= ord(ch) < 127 or ch in "\r\n\t") else "." for ch in decoded)
    cleaned = cleaned.strip()
    if len(cleaned) > max_chars:
        return cleaned[: max_chars - 3] + "..."
    return cleaned


async def _handle_ssh_client(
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
        writer.write(SSH_BANNER)
        await writer.drain()
        try:
            captured = await asyncio.wait_for(
                reader.read(config.ssh_max_bytes),
                timeout=config.connection_timeout_seconds,
            )
        except asyncio.TimeoutError:
            logger.debug("SSH decoy read timeout from %s:%d", src_ip, src_port)
    except OSError as exc:
        logger.debug("SSH decoy socket error from %s:%d: %s", src_ip, src_port, exc)
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except OSError:
            pass

    hit = HoneypotHit(
        timestamp=datetime.now(timezone.utc),
        service="ssh_fake",
        src_ip=src_ip,
        src_port=src_port,
        dest_port=bound_port,
        payload_preview=format_payload_preview(captured),
        bytes_received=len(captured),
        mitre=resolve_mitre(technique_id="T1595"),
        raw_data={
            "service": "ssh_fake",
            "banner_sent": SSH_BANNER.decode("ascii").strip(),
            "peer_ip": src_ip,
            "peer_port": src_port,
        },
    )
    try:
        await _emit_hit(on_hit, hit)
    except Exception as exc:
        logger.warning("Failed to record SSH honeypot hit: %s", exc)


async def start_ssh_honeypot(
    host: str,
    port: int,
    config: HoneypotConfig,
    on_hit: HitCallback,
    max_concurrent: int = 64,
) -> asyncio.Server:
    """Start the local asyncio SSH banner honeypot server."""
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
            await _handle_ssh_client(reader, writer, config, actual_port, on_hit)

    return await asyncio.start_server(client_cb, host=host, port=port)
