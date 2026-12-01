"""Windows Firewall NetSecurity wrapper with dry-run default and allowlist checks."""

from __future__ import annotations

import ipaddress
import json
import re
import subprocess
from typing import Callable

from core.logging_utils import get_logger
from response.allowlist import AllowlistGuard, ProtectedHostError

logger = get_logger("sentinel.response.firewall")

RunnerFn = Callable[[list[str]], subprocess.CompletedProcess[str]]
_SAFE_GROUP_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SAFE_RULE_NAME_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")


def _default_ps_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)


def sanitize_rule_suffix(ip_str: str) -> str:
    """Convert an IPv4/IPv6 string into a safe Windows Firewall rule name suffix."""
    return ip_str.replace(".", "_").replace(":", "_")


class WindowsFirewallManager:
    """Manages reversible group-tagged Windows Defender Firewall block rules."""

    def __init__(
        self,
        allowlist: AllowlistGuard,
        rule_group: str = "SentinelIDS",
        dry_run: bool = True,
        runner: RunnerFn | None = None,
    ) -> None:
        if not _SAFE_GROUP_RE.match(rule_group):
            raise ValueError(f"Invalid firewall rule group name: {rule_group!r}")
        self.allowlist = allowlist
        self.rule_group = rule_group
        self.dry_run = dry_run
        self._runner = runner or _default_ps_runner

    def build_rule_names(self, session_id: str, target_ip: str) -> tuple[str, str]:
        """Generate deterministic inbound and outbound rule display names."""
        short_sid = "".join(ch for ch in session_id[-12:] if ch.isalnum() or ch == "_")
        ip_part = sanitize_rule_suffix(target_ip)
        base = f"{self.rule_group}_{short_sid}_{ip_part}"
        return f"{base}_In", f"{base}_Out"

    def block_ip(self, target_ip: str, session_id: str) -> tuple[str, tuple[str, str], str]:
        """Block target_ip via Windows Firewall (or simulate in dry-run mode).

        Returns (status, (inbound_rule_name, outbound_rule_name), detail_message).
        Raises ProtectedHostError if target_ip is allowlisted/protected.
        """
        ip_obj = ipaddress.ip_address(target_ip.strip())
        clean_ip = str(ip_obj)

        # Defense-in-depth: re-verify allowlist immediately before creating firewall rules.
        protected, reason = self.allowlist.is_protected(
            clean_ip, require_discovery_for_live=not self.dry_run
        )
        if protected:
            raise ProtectedHostError(f"Refused to block protected IP {clean_ip}: {reason}")

        in_name, out_name = self.build_rule_names(session_id, clean_ip)
        if self.dry_run:
            logger.info("[DRY-RUN] Would block %s via rules %s / %s", clean_ip, in_name, out_name)
            return "dry_run", (in_name, out_name), f"Dry-run simulated block for {clean_ip}"

        ps_script = (
            f"New-NetFirewallRule -DisplayName '{in_name}' -Group '{self.rule_group}' "
            f"-Direction Inbound -RemoteAddress '{clean_ip}' -Action Block -Profile Any "
            f"-Enabled True -ErrorAction Stop | Out-Null; "
            f"New-NetFirewallRule -DisplayName '{out_name}' -Group '{self.rule_group}' "
            f"-Direction Outbound -RemoteAddress '{clean_ip}' -Action Block -Profile Any "
            f"-Enabled True -ErrorAction Stop | Out-Null"
        )
        proc = self._runner(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_script]
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "Unknown PowerShell error").strip()
            logger.error("Failed to create firewall rules for %s: %s", clean_ip, err)
            return "failed", (in_name, out_name), err

        logger.warning(
            "Quarantined %s via Windows Firewall rules %s, %s", clean_ip, in_name, out_name
        )
        return "executed", (in_name, out_name), f"Blocked {clean_ip} inbound/outbound"

    def unblock_rule_names(self, rule_names: tuple[str, ...]) -> tuple[bool, str]:
        """Remove specified firewall rule display names."""
        if not rule_names:
            return True, "No rules specified"

        safe_names = [
            name
            for name in rule_names
            if name.startswith(f"{self.rule_group}_") and _SAFE_RULE_NAME_RE.match(name)
        ]
        if not safe_names:
            return False, "Refused to remove rule names outside SentinelIDS group prefix"

        if self.dry_run:
            return True, f"Dry-run simulated unblock for {', '.join(safe_names)}"

        quoted = ",".join(f"'{n}'" for n in safe_names)
        ps_script = (
            f"Remove-NetFirewallRule -DisplayName @({quoted}) -ErrorAction SilentlyContinue"
        )
        proc = self._runner(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_script]
        )
        if proc.returncode != 0:
            return False, (proc.stderr or proc.stdout).strip()
        return True, f"Removed rules: {', '.join(safe_names)}"

    def list_active_group_rules(self) -> list[str]:
        """List DisplayNames of all Windows Firewall rules in the SentinelIDS group."""
        ps_script = (
            f"@(Get-NetFirewallRule -Group '{self.rule_group}' -ErrorAction SilentlyContinue "
            "| Select-Object -ExpandProperty DisplayName) | ConvertTo-Json -Compress"
        )
        proc = self._runner(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_script]
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return []
        try:
            loaded = json.loads(proc.stdout.strip())
        except json.JSONDecodeError:
            return []
        if isinstance(loaded, str):
            return [loaded]
        if isinstance(loaded, list):
            return [str(x) for x in loaded]
        return []
