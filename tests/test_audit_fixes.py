"""Regression tests verifying security, stability, attribution, and dashboard fixes."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import pandas as pd
import pytest

from core.config import ConfigError, HoneypotConfig, MLAnomalyConfig, ResponseConfig, load_settings
from core.mitre import resolve_mitre
from core.models import CorrelatedAlert, EventSource, NormalizedEvent, Severity
from correlation.engine import CorrelationEngine
from correlation.normalizer import normalize_raw_record
from correlation.window_store import HostWindowStore
from dashboard.app import _df_to_safe_csv_bytes, _parse_optional_utc
from dashboard.queries import load_attack_breakdown_df, load_raw_alerts_df
from honeypot.server import HoneypotServer
from ml_anomaly.feature_extractor import StreamingFeatureAggregator, extract_windows_from_records
from ml_anomaly.trainer import train_and_evaluate
from response.allowlist import AllowlistGuard, HostNetworkSnapshot
from response.audit import AuditLogger
from response.engine import ResponseEngine
from response.firewall import WindowsFirewallManager
from response.revert_all import revert_session_responses
from core.config import CorrelationConfig
from storage.repository import ForensicRepository


def _snapshot() -> HostNetworkSnapshot:
    return HostNetworkSnapshot(
        local_ips=frozenset({"192.168.56.1"}),
        gateway_ips=frozenset({"192.168.56.254"}),
        dns_ips=frozenset({"1.1.1.1"}),
        discovery_ok=True,
    )


def test_config_rejects_quoted_false_booleans_and_unsafe_rule_group(tmp_path: Path) -> None:
    quoted_false = tmp_path / "quoted_false.yaml"
    quoted_false.write_text('project:\n  lab_only: "false"\n', encoding="utf-8")
    with pytest.raises(ConfigError, match="lab_only"):
        load_settings(settings_path=quoted_false, root_dir=tmp_path)

    bad_group = tmp_path / "bad_group.yaml"
    bad_group.write_text(
        "response:\n  firewall_rule_group: \"SentinelIDS'; Remove-Item\"\n", encoding="utf-8"
    )
    with pytest.raises(ConfigError, match="firewall_rule_group"):
        load_settings(settings_path=bad_group, root_dir=tmp_path)

    guard = AllowlistGuard(snapshot=_snapshot())
    with pytest.raises(ValueError, match="Invalid firewall rule group"):
        WindowsFirewallManager(guard, rule_group="Bad;Group")


def test_normalizer_ftp530_attribution_and_malformed_record_resilience() -> None:
    # Rule sid:1000006 matches server (src_ip=192.168.56.1) -> attacker (dest_ip=192.168.56.101)
    ftp_530 = {
        "timestamp": "2026-12-01T12:00:00+0000",
        "event_type": "alert",
        "src_ip": "192.168.56.1",
        "src_port": 21,
        "dest_ip": "192.168.56.101",
        "dest_port": 51234,
        "proto": "TCP",
        "alert": {
            "signature_id": 1000006,
            "severity": 1,
            "signature": "SentinelIDS FTP Repeated Login Failures (530)",
            "metadata": {
                "mitre_tactic_id": ["TA0006"],
                "mitre_technique_id": ["T1110.001"],
                "attacker_field": ["dest_ip"],
            },
        },
    }
    ev = normalize_raw_record("suricata", ftp_530)
    assert ev is not None
    assert ev.src_ip == "192.168.56.101"
    assert ev.dest_ip == "192.168.56.1"
    assert ev.dest_port == 21

    # Malformed timestamps and non-dict nested fields must safely skip instead of raising.
    bad_ts = {"timestamp": "not-a-timestamp", "event_type": "alert", "src_ip": "10.0.0.9"}
    assert normalize_raw_record("suricata", bad_ts) is None
    assert normalize_raw_record("honeypot", {"timestamp": "bad-ts", "src_ip": "10.0.0.9"}) is None

    bad_alert = {
        "timestamp": "2026-12-01T12:00:00+0000",
        "event_type": "alert",
        "src_ip": "10.0.0.9",
        "alert": "corrupted-string",
    }
    norm_bad = normalize_raw_record("suricata", bad_alert)
    assert norm_bad is not None and norm_bad.signature == "Suricata Alert"

    agg = StreamingFeatureAggregator(window_seconds=10)
    assert agg.add_record({"timestamp": "bad", "event_type": "flow", "src_ip": "10.0.0.9"}) == []
    assert (
        agg.add_record(
            {
                "timestamp": "2026-12-01T12:00:00+0000",
                "event_type": "flow",
                "src_ip": "10.0.0.9",
                "flow": "not-a-dict",
            }
        )
        == []
    )
    assert len(agg.flush_all()) == 1


def test_window_store_evicts_stale_hosts_and_cooldown_handles_jitter() -> None:
    store = HostWindowStore(max_window_seconds=60)
    base = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
    tag = resolve_mitre(technique_id="T1046")

    for idx in range(280):
        octet3, octet4 = divmod(idx, 200)
        ev = NormalizedEvent(
            timestamp=base,
            source=EventSource.SURICATA,
            event_type="alert",
            src_ip=f"10.1.{octet3}.{octet4 + 1}",
            dest_ip="192.168.56.1",
            src_port=40000 + idx,
            dest_port=80,
            proto="TCP",
            severity=Severity.MEDIUM,
            signature="Scan",
            mitre=tag,
        )
        store.add(ev)

    # Trigger an event 120s later so stale hosts (>60s) get evicted across all keys.
    later = NormalizedEvent(
        timestamp=base + timedelta(seconds=120),
        source=EventSource.SURICATA,
        event_type="alert",
        src_ip="10.2.0.1",
        dest_ip="192.168.56.1",
        src_port=50000,
        dest_port=80,
        proto="TCP",
        severity=Severity.MEDIUM,
        signature="Scan",
        mitre=tag,
    )
    store.add(later)
    assert list(store._events_by_host.keys()) == ["10.2.0.1"]

    corr_cfg = CorrelationConfig(
        max_window_seconds=300,
        cooldown_seconds=60,
        corr_001_window_seconds=60,
        corr_002_window_seconds=120,
        corr_003_window_seconds=180,
        corr_004_window_seconds=90,
        corr_004_min_unique_ports=3,
        corr_005_window_seconds=30,
    )
    engine = CorrelationEngine(corr_cfg, "s1")
    hp = NormalizedEvent(
        timestamp=base + timedelta(seconds=10),
        source=EventSource.HONEYPOT,
        event_type="honeypot_hit",
        src_ip="192.168.56.55",
        dest_ip="127.0.0.1",
        src_port=1111,
        dest_port=2222,
        proto="TCP",
        severity=Severity.HIGH,
        signature="Honeypot Hit",
        mitre=resolve_mitre(technique_id="T1595"),
        is_honeypot=True,
    )
    real = NormalizedEvent(
        timestamp=base + timedelta(seconds=15),
        source=EventSource.SURICATA,
        event_type="alert",
        src_ip="192.168.56.55",
        dest_ip="192.168.56.1",
        src_port=2222,
        dest_port=80,
        proto="TCP",
        severity=Severity.MEDIUM,
        signature="Scan",
        mitre=tag,
    )
    jitter_earlier = NormalizedEvent(
        timestamp=base + timedelta(seconds=12),
        source=EventSource.SURICATA,
        event_type="alert",
        src_ip="192.168.56.55",
        dest_ip="192.168.56.1",
        src_port=2223,
        dest_port=443,
        proto="TCP",
        severity=Severity.MEDIUM,
        signature="Scan",
        mitre=tag,
    )
    assert engine.process_event(hp) == []
    assert len(engine.process_event(real)) == 1
    # Out-of-order event inside cooldown must still respect cooldown.
    assert engine.process_event(jitter_earlier) == []


def test_ml_flush_expired_and_trainer_validation_mode() -> None:
    agg = StreamingFeatureAggregator(window_seconds=10)
    t0 = datetime(2026, 12, 1, 15, 0, 2, tzinfo=timezone.utc)
    agg.add_record(
        {
            "timestamp": t0.isoformat(),
            "event_type": "flow",
            "src_ip": "192.168.56.77",
            "dest_ip": "192.168.56.1",
            "dest_port": 80,
            "flow_id": 1,
            "flow": {"pkts_toserver": 5, "pkts_toclient": 5, "bytes_toserver": 400, "bytes_toclient": 800, "state": "closed"},  # noqa: E501
        }
    )
    # Still within active 10s bucket or just ended (< 1 full window elapsed): not expired yet.
    assert agg.flush_expired(t0 + timedelta(seconds=10)) == []
    # Once >= 1 full window after bucket end has elapsed, bucket flushes without new traffic.
    flushed = agg.flush_expired(t0 + timedelta(seconds=25))
    assert len(flushed) == 1
    assert flushed[0].src_ip == "192.168.56.77"

    records = []
    for i in range(6):
        ts = (t0 + timedelta(seconds=i * 10)).isoformat()
        records.append(
            {
                "timestamp": ts,
                "event_type": "flow",
                "src_ip": "192.168.56.10",
                "dest_ip": "192.168.56.1",
                "dest_port": 80,
                "flow_id": i + 10,
                "flow": {"pkts_toserver": 4, "pkts_toclient": 4, "bytes_toserver": 300, "bytes_toclient": 600, "state": "closed"},  # noqa: E501
            }
        )
    small_windows = extract_windows_from_records(records, window_seconds=10)
    cfg = MLAnomalyConfig(
        enabled=True,
        window_seconds=10,
        min_packets_per_window=3,
        contamination=0.05,
        n_estimators=50,
        random_state=42,
        model_path=Path("unused.joblib"),
        metrics_path=Path("unused.json"),
    )
    _, metrics = train_and_evaluate(small_windows, cfg)
    assert metrics["validation_mode"] == "in_sample_fallback"


def test_revert_all_handles_over_1000_rows_and_reaper_resilience(tmp_path: Path) -> None:
    repo = ForensicRepository(tmp_path / "db.sqlite")
    sid = repo.create_session(mode="live", interface_or_pcap="192.168.182.1", dry_run=True)
    cfg = ResponseConfig(
        dry_run=True,
        quarantine_ttl_minutes=15,
        audit_log_path=tmp_path / "audit.jsonl",
        firewall_rule_group="SentinelIDS",
        notifications_enabled=False,
        allowlist_path=tmp_path / "allowlist.yaml",
    )
    guard = AllowlistGuard(snapshot=_snapshot())
    audit = AuditLogger(cfg.audit_log_path, repository=repo)
    fw = WindowsFirewallManager(guard, dry_run=True)
    engine = ResponseEngine(cfg, sid, guard, audit, fw)

    # First quarantine an external IP at index 0, then bury it under 1020 low-severity log rows.
    first_corr = CorrelatedAlert(
        session_id=sid,
        timestamp=datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc),
        rule_id="CORR-002",
        rule_name="Hostile Recon",
        src_ip="192.168.56.200",
        severity=Severity.CRITICAL,
        confidence_score=95,
        title="Hostile Recon",
        description="Honeypot hit",
        evidence_event_ids=("a", "b"),
        mitre=resolve_mitre(technique_id="T1595"),
    )
    rec = engine.handle_correlated_alert(first_corr)
    assert rec.status == "dry_run"

    low_tag = resolve_mitre(technique_id="T1046")
    with repo._connect(write=True) as conn:
        rows = [
            (
                f"low_{i}",
                sid,
                "2026-12-01T11:00:00.000000Z",
                "raw_alert",
                f"ev_{i}",
                "192.168.56.201",
                "log_only",
                "LOW",
                "none",
                "automated",
                1,
                "logged",
                None,
                "{}",
            )
            for i in range(1020)
        ]
        conn.executemany(
            """
            INSERT INTO responses_taken (
                audit_uuid, session_id, timestamp, trigger_type, trigger_id,
                target_ip, action, tier, rule_name, actor, dry_run, status,
                expires_at, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )

    # Sync must still retain the earlier quarantine beyond row 1000.
    engine._sync_active_blocks_with_db()
    assert "192.168.56.200" in engine._active_blocks

    # Kill switch must revert even past row 1000.
    reverted = revert_session_responses(
        repo, audit, fw, session_id=sid, include_dry_run_records=True
    )
    assert rec.audit_uuid in reverted
    assert low_tag.technique_id == "T1046"

    # Reaper thread survives transient exceptions cleanly.
    calls = {"n": 0}
    orig_expire = engine.expire_stale_blocks

    def flaky_expire():
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("Transient DB error")
        return orig_expire()

    engine.expire_stale_blocks = flaky_expire  # type: ignore[method-assign]
    engine.start_reaper(interval_seconds=0.05)
    try:
        import time

        time.sleep(0.18)
        assert calls["n"] >= 2
        assert engine._reaper_thread is not None and engine._reaper_thread.is_alive()
    finally:
        engine.stop_reaper()


def test_dashboard_attack_filtering_untruncated_queries_and_csv_sanitization(
    tmp_path: Path,
) -> None:
    db = tmp_path / "forensics.db"
    repo = ForensicRepository(db)
    sid = repo.create_session(mode="replay", interface_or_pcap="test.pcap", dry_run=True)
    ts = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)

    # Insert 350 raw alerts spanning two attacker IPs to verify zero silent truncation at 200/300.
    for idx in range(350):
        src = "192.168.56.101" if idx < 340 else "192.168.56.222"
        sev = Severity.MEDIUM if idx < 340 else Severity.CRITICAL
        tech = "T1046" if idx < 340 else "T1190"
        repo.insert_raw_alert(
            sid,
            NormalizedEvent(
                timestamp=ts + timedelta(seconds=idx),
                source=EventSource.SURICATA,
                event_type="alert",
                src_ip=src,
                dest_ip="192.168.56.1",
                src_port=40000 + idx,
                dest_port=80,
                proto="TCP",
                severity=sev,
                signature="Sig",
                mitre=resolve_mitre(technique_id=tech),
                event_id=f"ev_{idx}",
            ),
        )

    raw_df = load_raw_alerts_df(db, session_id=sid)
    assert len(raw_df) == 350

    # MITRE breakdown must respect src_ip and severity filters.
    attack_ip2 = load_attack_breakdown_df(db, session_id=sid, src_ip="192.168.56.222")
    assert list(attack_ip2["mitre_technique_id"]) == ["T1190"]
    assert int(attack_ip2["hit_count"].iloc[0]) == 10

    attack_med = load_attack_breakdown_df(db, session_id=sid, severities=["MEDIUM"])
    assert list(attack_med["mitre_technique_id"]) == ["T1046"]

    # CSV sanitization prefixes dangerous formula prefixes.
    csv_text = _df_to_safe_csv_bytes(
        pd.DataFrame([{"sig": "=cmd|' /C calc'!A0", "ok": "Normal Scan"}])
    ).decode("utf-8")
    assert "'=cmd|" in csv_text
    assert "Normal Scan" in csv_text

    # Timeline timestamp validator handles valid & invalid ISO inputs.
    iso_ok, err_ok = _parse_optional_utc("2026-12-01T12:00:00Z", "Start")
    assert err_ok is None and iso_ok == "2026-12-01T12:00:00.000000Z"
    iso_bad, err_bad = _parse_optional_utc("not-a-date", "Start")
    assert iso_bad is None and err_bad is not None


@pytest.mark.asyncio
async def test_http_honeypot_keepalive_no_stall_and_redacts_secrets(tmp_path: Path) -> None:
    cfg = HoneypotConfig(
        enabled=True,
        bind_host="127.0.0.1",
        ssh_port=0,
        http_port=0,
        connection_timeout_seconds=5.0,
        ssh_max_bytes=128,
        http_max_bytes=2048,
    )
    hp_log = tmp_path / "hp.jsonl"
    server = HoneypotServer(cfg, hp_log)
    await server.start(ssh_port=0, http_port=0)
    _, http_port = server.bound_ports
    assert http_port is not None

    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", http_port)
        body = b"username=admin&password=SuperSecretPassword"
        req = (
            b"POST /admin HTTP/1.1\r\n"
            b"Host: localhost\r\n"
            + f"Content-Length: {len(body)}\r\n".encode("ascii")
            + b"\r\n"
            + body
        )
        # Keep-alive: do NOT call write_eof() — server must answer promptly without waiting 5s.
        writer.write(req)
        await writer.drain()
        resp = await asyncio.wait_for(reader.read(2048), timeout=1.5)
        assert b"401 Unauthorized" in resp
        writer.close()
        await writer.wait_closed()
        await asyncio.sleep(0.1)
    finally:
        await server.stop()

    entries = [json.loads(line) for line in hp_log.read_text(encoding="utf-8").splitlines()]
    assert len(entries) == 1
    assert "SuperSecretPassword" not in entries[0]["payload_preview"]
    assert "password=[REDACTED]" in entries[0]["payload_preview"]
