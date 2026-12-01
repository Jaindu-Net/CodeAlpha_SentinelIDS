"""Defensive honeypot lifecycle manager feeding the SentinelIDS correlation pipeline."""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path
import threading
from typing import Callable

from core.config import HoneypotConfig, _validate_local_bind_host, load_settings
from core.logging_utils import get_logger
from core.models import HoneypotHit, format_utc_iso
from honeypot.fake_http import start_http_honeypot
from honeypot.fake_ssh import start_ssh_honeypot
from storage.repository import ForensicRepository

logger = get_logger("sentinel.honeypot.server")


class HoneypotServer:
    """Manages local-only SSH and HTTP decoy services and logs hits to JSONL + SQLite."""

    def __init__(
        self,
        config: HoneypotConfig,
        log_path: Path | str,
        repository: ForensicRepository | None = None,
        session_id: str | None = None,
        on_hit_callback: Callable[[HoneypotHit], None] | None = None,
    ) -> None:
        self.bind_host = _validate_local_bind_host(config.bind_host)
        self.config = config
        self.log_path = Path(log_path)
        self.repository = repository
        self.session_id = session_id
        self.on_hit_callback = on_hit_callback
        self._write_lock = threading.Lock()
        self._ssh_server: asyncio.Server | None = None
        self._http_server: asyncio.Server | None = None

    @property
    def bound_ports(self) -> tuple[int | None, int | None]:
        """Return currently bound (ssh_port, http_port) for ephemeral port discovery."""
        ssh_port = (
            int(self._ssh_server.sockets[0].getsockname()[1])
            if self._ssh_server and self._ssh_server.sockets
            else None
        )
        http_port = (
            int(self._http_server.sockets[0].getsockname()[1])
            if self._http_server and self._http_server.sockets
            else None
        )
        return ssh_port, http_port

    def record_hit(self, hit: HoneypotHit) -> None:
        """Append hit event to honeypot_events.jsonl and optional SQLite repository."""
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "hit_id": hit.hit_id,
            "timestamp": format_utc_iso(hit.timestamp),
            "source": "honeypot",
            "event_type": "honeypot_hit",
            "service": hit.service,
            "src_ip": hit.src_ip,
            "src_port": hit.src_port,
            "dest_ip": self.bind_host,
            "dest_port": hit.dest_port,
            "proto": "TCP",
            "bytes_received": hit.bytes_received,
            "payload_preview": hit.payload_preview,
            "mitre_tactic_id": hit.mitre.tactic_id,
            "mitre_tactic_name": hit.mitre.tactic_name,
            "mitre_technique_id": hit.mitre.technique_id,
            "mitre_technique_name": hit.mitre.technique_name,
            "raw_data": hit.raw_data,
        }
        with self._write_lock:
            with self.log_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, default=str) + "\n")
                handle.flush()

        if self.repository is not None and self.session_id:
            self.repository.insert_honeypot_hit(self.session_id, hit)

        if self.on_hit_callback is not None:
            self.on_hit_callback(hit)

        logger.warning(
            "Honeypot hit [%s] from %s:%d -> port %d (%d bytes)",
            hit.service,
            hit.src_ip,
            hit.src_port,
            hit.dest_port,
            hit.bytes_received,
        )

    async def record_hit_async(self, hit: HoneypotHit) -> None:
        """Offload blocking disk/SQLite hit persistence off the asyncio event loop."""
        await asyncio.to_thread(self.record_hit, hit)

    async def start(self, ssh_port: int | None = None, http_port: int | None = None) -> None:
        """Bind both local decoy listeners."""
        target_ssh = self.config.ssh_port if ssh_port is None else ssh_port
        target_http = self.config.http_port if http_port is None else http_port

        self._ssh_server = await start_ssh_honeypot(
            self.bind_host, target_ssh, self.config, self.record_hit_async
        )
        self._http_server = await start_http_honeypot(
            self.bind_host, target_http, self.config, self.record_hit_async
        )
        actual_ssh, actual_http = self.bound_ports
        logger.info(
            "Honeypot listening locally on %s (SSH:%s, HTTP:%s)",
            self.bind_host,
            actual_ssh,
            actual_http,
        )

    async def stop(self) -> None:
        """Gracefully close both decoy servers."""
        for srv in (self._ssh_server, self._http_server):
            if srv is not None:
                srv.close()
                await srv.wait_closed()
        self._ssh_server = None
        self._http_server = None

    async def serve_forever(self) -> None:
        """Start listeners and serve until cancelled."""
        await self.start()
        try:
            while True:
                await asyncio.sleep(1.0)
        finally:
            await self.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description="Run SentinelIDS local defensive honeypot")
    parser.add_argument("--settings", default="config/settings.yaml", help="Path to settings.yaml")
    args = parser.parse_args()

    settings = load_settings(args.settings)
    server = HoneypotServer(
        config=settings.honeypot,
        log_path=settings.ingestion.honeypot_log_path,
    )
    try:
        asyncio.run(server.serve_forever())
    except KeyboardInterrupt:
        logger.info("Honeypot stopped by user.")


if __name__ == "__main__":
    main()
