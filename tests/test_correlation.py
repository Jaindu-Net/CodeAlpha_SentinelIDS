"""Unit tests for Phase 4 multi-stage correlation engine and event-time windowing."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from core.config import CorrelationConfig
from core.mitre import resolve_mitre
from core.models import AnomalyResult, EventSource, NormalizedEvent, Severity
from correlation.engine import CorrelationEngine
from correlation.eve_tailer import read_replay_events
from correlation.normalizer import normalize_ml_anomaly, normalize_raw_record

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _default_corr_config() -> CorrelationConfig:
    return CorrelationConfig(
        max_window_seconds=300,
        cooldown_seconds=60,
        corr_001_window_seconds=60,
        corr_002_window_seconds=120,
        corr_003_window_seconds=180,
        corr_004_window_seconds=90,
        corr_004_min_unique_ports=3,
        corr_005_window_seconds=30,
    )


def _make_alert(
    ts: datetime,
    src_ip: str,
    sid: int,
    tech: str,
    event_id: str,
    dest_port: int = 80,
    is_honeypot: bool = False,
) -> NormalizedEvent:
    return NormalizedEvent(
        event_id=event_id,
        timestamp=ts,
        source=EventSource.HONEYPOT if is_honeypot else EventSource.SURICATA,
        event_type="honeypot_hit" if is_honeypot else "alert",
        src_ip=src_ip,
        dest_ip="192.168.56.1",
        src_port=50000,
        dest_port=dest_port,
        proto="TCP",
        severity=Severity.HIGH if is_honeypot else Severity.MEDIUM,
        signature=f"Sig {sid}",
        signature_id=None if is_honeypot else sid,
        mitre=resolve_mitre(technique_id=tech),
        is_honeypot=is_honeypot,
    )


def test_corr_001_positive_boundary_and_cooldown() -> None:
    engine = CorrelationEngine(_default_corr_config(), session_id="s1")
    t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)

    assert engine.process_event(_make_alert(t0, "10.0.0.5", 1000002, "T1046", "e1")) == []
    # Within 60s -> fires CORR-001.
    fired = engine.process_event(
        _make_alert(
            t0 + timedelta(seconds=45), "10.0.0.5", 1000003, "T1110.001", "e2", dest_port=22
        )
    )
    assert [a.rule_id for a in fired] == ["CORR-001"]
    assert fired[0].severity is Severity.HIGH

    # Repeat 5s later -> suppressed by 60s cooldown.
    suppressed = engine.process_event(
        _make_alert(
            t0 + timedelta(seconds=50), "10.0.0.5", 1000003, "T1110.001", "e3", dest_port=22
        )
    )
    assert suppressed == []

    # Outside 60s window for a fresh host -> should NOT fire CORR-001.
    assert engine.process_event(_make_alert(t0, "10.0.0.9", 1000002, "T1046", "e4")) == []
    too_late = engine.process_event(
        _make_alert(
            t0 + timedelta(seconds=65), "10.0.0.9", 1000003, "T1110.001", "e5", dest_port=22
        )
    )
    assert too_late == []


def test_corr_002_honeypot_plus_real_probe() -> None:
    engine = CorrelationEngine(_default_corr_config(), session_id="s2")
    t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)

    hp = _make_alert(t0, "192.168.56.20", 0, "T1595", "hp1", dest_port=2222, is_honeypot=True)
    assert engine.process_event(hp) == []

    real_probe = _make_alert(
        t0 + timedelta(seconds=20), "192.168.56.20", 1000002, "T1046", "r1", dest_port=443
    )
    escalated = engine.process_event(real_probe)
    assert [a.rule_id for a in escalated] == ["CORR-002"]
    assert escalated[0].severity is Severity.CRITICAL
    assert escalated[0].mitre.technique_id == "T1595"


def test_corr_004_and_corr_005_ml_integration() -> None:
    engine = CorrelationEngine(_default_corr_config(), session_id="s3")
    t0 = datetime(2026, 12, 1, 10, 0, 0, tzinfo=timezone.utc)

    # Three distinct ports in raw flow telemetry + ML anomaly -> CORR-004.
    for idx, port in enumerate((80, 443, 8080)):
        flow_ev = NormalizedEvent(
            event_id=f"f{idx}",
            timestamp=t0 + timedelta(seconds=idx * 5),
            source=EventSource.SURICATA,
            event_type="flow",
            src_ip="10.1.1.50",
            dest_ip="10.1.1.1",
            src_port=50000 + idx,
            dest_port=port,
            proto="TCP",
            severity=Severity.INFO,
            signature="Suricata flow telemetry",
            mitre=resolve_mitre(technique_id="T1046"),
        )
        assert engine.process_event(flow_ev) == []

    ml_ev = normalize_ml_anomaly(
        AnomalyResult(
            timestamp=t0 + timedelta(seconds=20),
            src_ip="10.1.1.50",
            is_anomaly=True,
            anomaly_score=-0.2,
            window_seconds=10,
            packet_count=45,
            features={"unique_dest_ports": 3.0},
            contributing_features=(("unique_dest_ports", 4.5),),
            mitre=resolve_mitre(technique_id="T1046"),
        )
    )
    corr4 = engine.process_event(ml_ev)
    assert [a.rule_id for a in corr4] == ["CORR-004"]

    # Subsequent DoS alert within 30s -> triggers CORR-005.
    dos = _make_alert(t0 + timedelta(seconds=25), "10.1.1.50", 1000010, "T1498.001", "dos1")
    corr5 = engine.process_event(dos)
    assert any(a.rule_id == "CORR-005" for a in corr5)


def test_replay_fixture_deterministically_triggers_corr_001_and_003() -> None:
    engine = CorrelationEngine(_default_corr_config(), session_id="replay1")
    fired_ids: list[str] = []
    for source_hint, raw in read_replay_events(FIXTURES / "sample_eve.jsonl"):
        ev = normalize_raw_record(source_hint, raw)
        assert ev is not None
        fired_ids.extend(a.rule_id for a in engine.process_event(ev))

    assert fired_ids == ["CORR-001", "CORR-003"]
