"""Safety and functional tests for Phase 7 response engine, allowlist, audit, and kill switch."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import subprocess
import pytest

from core.config import AllowlistConfig, ResponseConfig
from core.mitre import resolve_mitre
from core.models import CorrelatedAlert, Severity
from response.allowlist import AllowlistGuard, HostNetworkSnapshot, ProtectedHostError
from response.audit import AuditLogger
from response.engine import ResponseEngine
from response.firewall import WindowsFirewallManager
from response.revert_all import revert_session_responses
from storage.repository import ForensicRepository


def _snapshot(ok: bool = True) -> HostNetworkSnapshot:
    return HostNetworkSnapshot(
        local_ips=frozenset({"192.168.56.1"}),
        gateway_ips=frozenset({"192.168.56.254"}),
        dns_ips=frozenset({"1.1.1.1"}),
        discovery_ok=ok,
    )


def _response_cfg(tmp_path: Path, dry_run: bool = True) -> ResponseConfig:
    return ResponseConfig(
        dry_run=dry_run,
        quarantine_ttl_minutes=15,
        audit_log_path=tmp_path / "response_audit.jsonl",
        firewall_rule_group="SentinelIDS",
        notifications_enabled=False,
        allowlist_path=tmp_path / "allowlist.yaml",
    )


def _sample_corr(sid: str, src_ip: str, severity: Severity = Severity.CRITICAL) -> CorrelatedAlert:
    return CorrelatedAlert(
        session_id=sid,
        timestamp=datetime.now(timezone.utc),
        rule_id="CORR-002",
        rule_name="Confirmed Hostile Reconnaissance",
        src_ip=src_ip,
        severity=severity,
        confidence_score=95,
        title=f"Confirmed Hostile Reconnaissance from {src_ip}",
        description="Honeypot + real probe",
        evidence_event_ids=("hp1", "ev1"),
        mitre=resolve_mitre(technique_id="T1595"),
    )


def test_allowlist_protects_self_gateway_dns_loopback_and_fails_closed(tmp_path: Path) -> None:
    guard = AllowlistGuard(
        yaml_config=AllowlistConfig(trusted_hosts=("10.99.0.5/32",)),
        snapshot=_snapshot(ok=True),
    )
    protected_samples = (
        "127.0.0.1",
        "::1",
        "192.168.56.1",
        "192.168.56.254",
        "1.1.1.1",
        "10.99.0.5",
    )
    for protected_ip in protected_samples:
        is_prot, reason = guard.is_protected(protected_ip)
        assert is_prot is True, f"{protected_ip} should be protected"
        assert reason

    is_prot_attacker, _ = guard.is_protected("192.168.56.101")
    assert is_prot_attacker is False

    # Fail closed if host discovery failed.
    broken_guard = AllowlistGuard(snapshot=_snapshot(ok=False))
    is_prot_fail, reason_fail = broken_guard.is_protected(
        "192.168.56.101", require_discovery_for_live=True
    )
    assert is_prot_fail is True
    assert "failing closed" in reason_fail.lower()

    fw = WindowsFirewallManager(
        guard,
        dry_run=False,
        runner=lambda cmd: subprocess.CompletedProcess(cmd, 0, "", ""),
    )
    with pytest.raises(ProtectedHostError):
        fw.block_ip("192.168.56.254", "sess1")


def test_dry_run_default_never_invokes_powershell_and_audits_first(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def fake_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    repo = ForensicRepository(tmp_path / "db.sqlite")
    sid = repo.create_session(mode="live", interface_or_pcap="loopback", dry_run=True)
    cfg = _response_cfg(tmp_path, dry_run=True)
    guard = AllowlistGuard(snapshot=_snapshot(ok=True))
    audit = AuditLogger(cfg.audit_log_path, repository=repo)
    fw = WindowsFirewallManager(guard, dry_run=True, runner=fake_runner)
    engine = ResponseEngine(cfg, sid, guard, audit, fw)

    rec = engine.handle_correlated_alert(_sample_corr(sid, "192.168.56.101"))
    assert rec.status == "dry_run"
    assert calls == []

    entries = audit.read_all_entries()
    assert [e["event"] for e in entries] == ["intent", "outcome"]
    assert entries[0]["status"] == "intent_pending"
    assert entries[1]["status"] == "dry_run"


def test_audit_write_failure_aborts_firewall_execution(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def fake_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    class BrokenAuditLogger(AuditLogger):
        def record_pre_execution_intent(self, record) -> None:
            raise OSError("Simulated disk full")

    cfg = _response_cfg(tmp_path, dry_run=False)
    guard = AllowlistGuard(snapshot=_snapshot(ok=True))
    fw = WindowsFirewallManager(guard, dry_run=False, runner=fake_runner)
    engine = ResponseEngine(cfg, "s_fail", guard, BrokenAuditLogger(cfg.audit_log_path), fw)

    with pytest.raises(OSError, match="Simulated disk full"):
        engine.handle_correlated_alert(_sample_corr("s_fail", "192.168.56.101"))
    assert calls == []


def test_live_mocked_block_ttl_expiry_and_kill_switch_revert(tmp_path: Path) -> None:
    calls: list[list[str]] = []

    def fake_runner(cmd: list[str]) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    repo = ForensicRepository(tmp_path / "db.sqlite")
    sid = repo.create_session(mode="live", interface_or_pcap="vmnet1", dry_run=False)
    cfg = _response_cfg(tmp_path, dry_run=False)
    guard = AllowlistGuard(snapshot=_snapshot(ok=True))
    audit = AuditLogger(cfg.audit_log_path, repository=repo)
    fw = WindowsFirewallManager(guard, dry_run=False, runner=fake_runner)
    engine = ResponseEngine(cfg, sid, guard, audit, fw)

    res1 = engine.handle_correlated_alert(_sample_corr(sid, "192.168.56.101"))
    assert res1.status == "executed"
    assert len(calls) == 1
    assert "New-NetFirewallRule" in calls[0][-1]

    # Duplicate block on same IP should deduplicate cleanly without new PS call.
    res_dup = engine.handle_correlated_alert(_sample_corr(sid, "192.168.56.101"))
    assert res_dup.status == "deduplicated"
    assert len(calls) == 1

    # Kill-switch revert removes rule and updates SQLite + JSONL.
    reverted = revert_session_responses(repo, audit, fw, session_id=sid)
    assert reverted == [res1.audit_uuid]
    assert len(calls) == 2
    assert "Remove-NetFirewallRule" in calls[1][-1]
    assert repo.get_active_blocks(session_id=sid) == []

    # Verify TTL expiry path on a second block.
    res2 = engine.handle_correlated_alert(_sample_corr(sid, "192.168.56.102"))
    assert res2.status == "executed"
    expired = engine.expire_stale_blocks(now=datetime.now(timezone.utc) + timedelta(minutes=20))
    assert expired == ["192.168.56.102"]
