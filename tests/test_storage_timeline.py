"""Unit tests for Phase 3 SQLite forensic store and chronological timeline reconstruction."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3

from core.mitre import resolve_mitre
from core.models import (
    AuditRecord,
    CorrelatedAlert,
    EventSource,
    HoneypotHit,
    NormalizedEvent,
    Severity,
)
from storage.repository import ForensicRepository


def test_sqlite_wal_and_all_five_tables_created(tmp_path: Path) -> None:
    db_path = tmp_path / "forensics.db"
    repo = ForensicRepository(db_path)

    with sqlite3.connect(db_path) as conn:
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type IN ('table', 'view')"
            ).fetchall()
        }

    assert str(mode).lower() == "wal"
    for expected in (
        "scan_sessions",
        "raw_alerts",
        "correlated_alerts",
        "responses_taken",
        "honeypot_hits",
        "response_audit_log",
        "unified_timeline",
    ):
        assert expected in tables
    assert repo.list_sessions() == []


def test_unified_timeline_chronological_order_and_attack_breakdown(tmp_path: Path) -> None:
    repo = ForensicRepository(tmp_path / "forensics.db")
    base_ts = datetime(2026, 12, 1, 12, 0, 0, tzinfo=timezone.utc)
    sid = repo.create_session(mode="live", interface_or_pcap=r"\Device\NPF_Loopback", dry_run=True)

    # Insert intentionally out of timestamp order to verify chronological reconstruction.
    corr = CorrelatedAlert(
        session_id=sid,
        timestamp=base_ts + timedelta(seconds=20),
        rule_id="CORR-002",
        rule_name="Confirmed Hostile Reconnaissance",
        src_ip="192.168.56.101",
        severity=Severity.CRITICAL,
        confidence_score=95,
        title="Confirmed Hostile Reconnaissance",
        description="Honeypot hit followed by real port probe",
        evidence_event_ids=("ev1", "hp1"),
        mitre=resolve_mitre(technique_id="T1595"),
    )
    repo.insert_correlated_alert(corr)

    hp_hit = HoneypotHit(
        timestamp=base_ts,
        service="ssh_fake",
        src_ip="192.168.56.101",
        src_port=51111,
        dest_port=2222,
        payload_preview="SSH-2.0-Scanner",
        bytes_received=15,
        mitre=resolve_mitre(technique_id="T1595"),
        hit_id="hp1",
    )
    repo.insert_honeypot_hit(sid, hp_hit)

    raw = NormalizedEvent(
        event_id="ev1",
        timestamp=base_ts + timedelta(seconds=10),
        source=EventSource.SURICATA,
        event_type="alert",
        src_ip="192.168.56.101",
        dest_ip="192.168.56.1",
        src_port=51112,
        dest_port=80,
        proto="TCP",
        severity=Severity.HIGH,
        signature="SentinelIDS TCP SYN Port Scan Detected",
        signature_id=1000002,
        mitre=resolve_mitre(sid=1000002),
    )
    repo.insert_raw_alert(sid, raw)

    audit = AuditRecord(
        audit_uuid="aud1",
        session_id=sid,
        timestamp=base_ts + timedelta(seconds=25),
        trigger_type="correlated_alert",
        trigger_id=corr.alert_uuid,
        target_ip="192.168.56.101",
        action="quarantine",
        tier=Severity.CRITICAL,
        rule_name="SentinelIDS_test_block",
        actor="automated",
        dry_run=True,
        status="dry_run",
    )
    repo.insert_response_intent(audit)

    timeline = repo.get_timeline(session_id=sid)
    categories = [item["event_category"] for item in timeline]
    assert categories == ["honeypot_hit", "raw_alert", "correlated_alert", "response_action"]

    breakdown = repo.get_attack_breakdown(session_id=sid)
    techniques = {row["mitre_technique_id"]: row["hit_count"] for row in breakdown}
    assert techniques["T1595"] == 2
    assert techniques["T1046"] == 1
