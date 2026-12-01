"""Non-overridable allowlist guard protecting self, gateway, DNS, and lab assets."""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
import json
import socket
import subprocess
from typing import Iterable

from core.config import AllowlistConfig
from core.logging_utils import get_logger

logger = get_logger("sentinel.response.allowlist")

HARDCODED_PROTECTED_NETWORKS: tuple[
    ipaddress.IPv4Network | ipaddress.IPv6Network, ...
] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("ff00::/8"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("255.255.255.255/32"),
)


class ProtectedHostError(PermissionError):
    """Raised if any code path attempts to quarantine a protected/allowlisted address."""


@dataclass(frozen=True, slots=True)
class HostNetworkSnapshot:
    """Discovered local interface, gateway, and DNS server addresses."""

    local_ips: frozenset[str]
    gateway_ips: frozenset[str]
    dns_ips: frozenset[str]
    discovery_ok: bool


def _parse_ps_json_ips(raw_stdout: str) -> set[str]:
    ips: set[str] = set()
    text = raw_stdout.strip()
    if not text:
        return ips
    try:
        loaded = json.loads(text)
    except json.JSONDecodeError:
        return ips

    items = loaded if isinstance(loaded, list) else [loaded]
    for item in items:
        if isinstance(item, str):
            _add_if_valid_ip(item, ips)
        elif isinstance(item, list):
            for sub in item:
                if isinstance(sub, str):
                    _add_if_valid_ip(sub, ips)
    return ips


def _add_if_valid_ip(candidate: str, bucket: set[str]) -> None:
    cleaned = candidate.strip().split("%", maxsplit=1)[0]
    if not cleaned:
        return
    try:
        bucket.add(str(ipaddress.ip_address(cleaned)))
    except ValueError:
        return


def _run_ps_ip_query(ps_expr: str) -> set[str]:
    try:
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_expr],
            capture_output=True,
            text=True,
            timeout=6,
            check=False,
        )
        if proc.returncode != 0:
            return set()
        return _parse_ps_json_ips(proc.stdout)
    except (OSError, subprocess.SubprocessError):
        return set()


def discover_host_network() -> HostNetworkSnapshot:
    """Discover local machine IPs, default gateways, and configured DNS resolvers."""
    local_ips: set[str] = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            _add_if_valid_ip(str(info[4][0]), local_ips)
    except OSError:
        pass

    ps_local = _run_ps_ip_query(
        "@(Get-NetIPAddress -ErrorAction SilentlyContinue "
        "| Select-Object -ExpandProperty IPAddress) | ConvertTo-Json -Compress"
    )
    local_ips.update(ps_local)

    gateways = _run_ps_ip_query(
        "@(Get-NetRoute -DestinationPrefix '0.0.0.0/0','::/0' -ErrorAction SilentlyContinue "
        "| Select-Object -ExpandProperty NextHop) | ConvertTo-Json -Compress"
    )
    dns_servers = _run_ps_ip_query(
        "@(Get-DnsClientServerAddress -ErrorAction SilentlyContinue "
        "| Select-Object -ExpandProperty ServerAddresses) | ConvertTo-Json -Compress"
    )

    discovery_ok = bool(local_ips)
    if not discovery_ok:
        logger.warning("Failed to discover host local IPs; live blocking will fail closed.")

    return HostNetworkSnapshot(
        local_ips=frozenset(local_ips),
        gateway_ips=frozenset(gateways),
        dns_ips=frozenset(dns_servers),
        discovery_ok=discovery_ok,
    )


class AllowlistGuard:
    """Enforces non-overridable protection for self, gateway, DNS, and configured lab hosts."""

    def __init__(
        self,
        yaml_config: AllowlistConfig | None = None,
        snapshot: HostNetworkSnapshot | None = None,
    ) -> None:
        self.yaml_config = yaml_config or AllowlistConfig()
        self.snapshot = snapshot if snapshot is not None else discover_host_network()
        self._yaml_networks = self._compile_networks(
            [*self.yaml_config.protected_cidrs, *self.yaml_config.trusted_hosts]
        )

    @staticmethod
    def _compile_networks(
        entries: Iterable[str],
    ) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
        compiled: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for entry in entries:
            try:
                compiled.append(ipaddress.ip_network(entry.strip(), strict=False))
            except ValueError:
                logger.warning("Ignoring invalid allowlist network entry: %s", entry)
        return tuple(compiled)

    def refresh_host_network(self) -> None:
        """Refresh discovered host NIC, gateway, and DNS addresses."""
        self.snapshot = discover_host_network()

    def is_protected(
        self, target_ip: str, require_discovery_for_live: bool = True
    ) -> tuple[bool, str]:
        """Check whether target_ip is protected and return (protected, reason)."""
        try:
            ip_obj = ipaddress.ip_address(target_ip.strip().split("%", maxsplit=1)[0])
        except ValueError:
            return True, f"Invalid IP address format: {target_ip!r}"

        ip_norm = str(ip_obj)

        for net in HARDCODED_PROTECTED_NETWORKS:
            if ip_obj.version == net.version and ip_obj in net:
                return True, f"Hard-coded protected network ({net})"

        if ip_norm in self.snapshot.local_ips:
            return True, "Local host interface IP"
        if ip_norm in self.snapshot.gateway_ips:
            return True, "Default gateway IP"
        if ip_norm in self.snapshot.dns_ips:
            return True, "Configured OS DNS server IP"

        for net in self._yaml_networks:
            if ip_obj.version == net.version and ip_obj in net:
                return True, f"Configured allowlist entry ({net})"

        if require_discovery_for_live and not self.snapshot.discovery_ok:
            return True, "Host infrastructure discovery failed; failing closed"

        return False, ""
