"""Async unit and integration tests for Phase 6 local defensive honeypot."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import pytest

from core.config import ConfigError, HoneypotConfig
from honeypot.server import HoneypotServer
from storage.repository import ForensicRepository


def _test_hp_config(bind_host: str = "127.0.0.1") -> HoneypotConfig:
    return HoneypotConfig(
        enabled=True,
        bind_host=bind_host,
        ssh_port=0,
        http_port=0,
        connection_timeout_seconds=1.5,
        ssh_max_bytes=128,
        http_max_bytes=1024,
    )


def test_honeypot_refuses_wildcard_or_public_bind(tmp_path: Path) -> None:
    for bad_ip in ("0.0.0.0", "8.8.8.8"):
        cfg = _test_hp_config(bind_host=bad_ip)
        with pytest.raises(ConfigError):
            HoneypotServer(cfg, tmp_path / "hp.jsonl")


@pytest.mark.asyncio
async def test_ssh_and_http_honeypots_log_probes_and_feed_storage(tmp_path: Path) -> None:
    repo = ForensicRepository(tmp_path / "forensics.db")
    sid = repo.create_session(mode="live", interface_or_pcap=r"\Device\NPF_Loopback")
    hp_log = tmp_path / "honeypot_events.jsonl"
    server = HoneypotServer(_test_hp_config(), hp_log, repository=repo, session_id=sid)

    await server.start(ssh_port=0, http_port=0)
    ssh_port, http_port = server.bound_ports
    assert ssh_port is not None and http_port is not None

    try:
        # 1. Probe SSH decoy
        reader, writer = await asyncio.open_connection("127.0.0.1", ssh_port)
        banner = await reader.readline()
        assert b"SSH-2.0-OpenSSH" in banner
        writer.write(b"SSH-2.0-TestScanner\r\n" + b"A" * 500)
        await writer.drain()
        writer.close()
        await writer.wait_closed()

        # 2. Probe HTTP decoy
        reader_h, writer_h = await asyncio.open_connection("127.0.0.1", http_port)
        req = (
            b"POST /admin HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            b"User-Agent: SentinelScanner/1.0\r\n"
            b"Content-Length: 27\r\n\r\n"
            b"username=admin&password=123"
        )
        writer_h.write(req)
        await writer_h.drain()
        resp = await reader_h.read(2048)
        assert b"401 Unauthorized" in resp
        writer_h.close()
        await writer_h.wait_closed()

        await asyncio.sleep(0.15)
    finally:
        await server.stop()

    lines = [json.loads(line) for line in hp_log.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 2
    services = {row["service"]: row for row in lines}
    assert services["ssh_fake"]["bytes_received"] <= 128
    assert "SSH-2.0-TestScanner" in services["ssh_fake"]["payload_preview"]
    assert services["http_fake"]["raw_data"]["user_agent"] == "SentinelScanner/1.0"

    db_hits = repo.get_honeypot_hits(session_id=sid)
    assert len(db_hits) == 2
