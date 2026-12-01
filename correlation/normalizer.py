"""Event normalization from Suricata eve.json, honeypot JSONL, and ML anomalies."""

from __future__ import annotations

from datetime import datetime
import hashlib
import json
from typing import Any

from core.logging_utils import get_logger
from core.mitre import resolve_mitre
from core.models import (
    AnomalyResult,
    EventSource,
    HoneypotHit,
    NormalizedEvent,
    Severity,
    parse_utc_timestamp,
)

logger = get_logger("sentinel.normalizer")

SURICATA_TELEMETRY_TYPES = frozenset({"flow", "http", "dns", "tls", "ssh", "rdp", "ftp", "stats"})
_REVERSE_ATTRIBUTION_SIDS = frozenset({1000006})


def _safe_parse_timestamp(raw_ts: Any) -> datetime | None:
    try:
        return parse_utc_timestamp(raw_ts)
    except (TypeError, ValueError) as exc:
        logger.warning("Skipping record with invalid timestamp %r: %s", raw_ts, exc)
        return None


def _is_reverse_attacker_alert(metadata: dict[str, Any] | None, sid: int | None) -> bool:
    if sid in _REVERSE_ATTRIBUTION_SIDS:
        return True
    if not metadata:
        return False
    raw_field = metadata.get("attacker_field")
    if isinstance(raw_field, (list, tuple)):
        return bool(raw_field and str(raw_field[0]).strip().lower() == "dest_ip")
    return str(raw_field).strip().lower() == "dest_ip"


def is_alert_event(event: NormalizedEvent) -> bool:
    """Return True if event is a security alert/ML outlier (not background flow telemetry)."""
    if event.source is EventSource.ML_ANOMALY:
        return True
    if event.source is EventSource.SURICATA and event.event_type == "alert":
        return True
    return False


def _deterministic_event_id(source: str, raw: dict[str, Any]) -> str:
    """Generate a deterministic ID so replaying the same eve.json stays idempotent."""
    canonical = json.dumps(raw, sort_keys=True, default=str)
    return hashlib.sha256(f"{source}:{canonical}".encode("utf-8")).hexdigest()[:32]


def _safe_int(val: Any) -> int | None:
    if val is None:
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def normalize_raw_record(source_hint: str, raw: dict[str, Any]) -> NormalizedEvent | None:
    """Normalize a raw Suricata or honeypot JSON dict into a NormalizedEvent."""
    if source_hint == "honeypot" or raw.get("source") == "honeypot":
        return _normalize_honeypot_record(raw)
    return _normalize_suricata_record(raw)


def _normalize_honeypot_record(raw: dict[str, Any]) -> NormalizedEvent | None:
    ts = _safe_parse_timestamp(raw.get("timestamp"))
    if ts is None:
        return None
    service = str(raw.get("service", "decoy"))
    dest_port = _safe_int(raw.get("dest_port"))
    mitre = resolve_mitre(
        technique_id=str(raw.get("mitre_technique_id", "T1595")),
        tactic_id=str(raw.get("mitre_tactic_id", "TA0043")),
    )
    hit_id = str(raw.get("hit_id") or _deterministic_event_id("honeypot", raw))
    return NormalizedEvent(
        event_id=hit_id,
        timestamp=ts,
        source=EventSource.HONEYPOT,
        event_type="honeypot_hit",
        src_ip=str(raw.get("src_ip", "0.0.0.0")),
        dest_ip=str(raw.get("dest_ip", "127.0.0.1")),
        src_port=_safe_int(raw.get("src_port")),
        dest_port=dest_port,
        proto=str(raw.get("proto", "TCP")).upper(),
        severity=Severity.HIGH,
        signature=f"Honeypot Hit ({service} port {dest_port})",
        mitre=mitre,
        is_honeypot=True,
        raw_data=raw,
    )


def normalize_honeypot_hit(hit: HoneypotHit, dest_ip: str = "127.0.0.1") -> NormalizedEvent:
    """Convert an in-memory HoneypotHit dataclass directly into a NormalizedEvent."""
    return NormalizedEvent(
        event_id=hit.hit_id,
        timestamp=hit.timestamp,
        source=EventSource.HONEYPOT,
        event_type="honeypot_hit",
        src_ip=hit.src_ip,
        dest_ip=dest_ip,
        src_port=hit.src_port,
        dest_port=hit.dest_port,
        proto="TCP",
        severity=Severity.HIGH,
        signature=f"Honeypot Hit ({hit.service} port {hit.dest_port})",
        mitre=hit.mitre,
        is_honeypot=True,
        raw_data=hit.raw_data,
    )


def normalize_ml_anomaly(anomaly: AnomalyResult) -> NormalizedEvent:
    """Convert an AnomalyResult into a NormalizedEvent for storage and correlation."""
    top_desc = (
        f"{anomaly.contributing_features[0][0]} (z={anomaly.contributing_features[0][1]:.1f})"
        if anomaly.contributing_features
        else "multivariate outlier"
    )
    severity = Severity.HIGH if anomaly.anomaly_score <= -0.15 else Severity.MEDIUM
    event_id = _deterministic_event_id(
        "ml_anomaly",
        {
            "ts": anomaly.timestamp.isoformat(),
            "src_ip": anomaly.src_ip,
            "score": round(anomaly.anomaly_score, 6),
        },
    )
    return NormalizedEvent(
        event_id=event_id,
        timestamp=anomaly.timestamp,
        source=EventSource.ML_ANOMALY,
        event_type="ml_anomaly",
        src_ip=anomaly.src_ip,
        dest_ip="0.0.0.0",
        src_port=None,
        dest_port=None,
        proto="FLOW",
        severity=severity,
        signature=f"ML IsolationForest Outlier: {top_desc}",
        mitre=anomaly.mitre,
        is_honeypot=False,
        raw_data={
            "anomaly_score": anomaly.anomaly_score,
            "window_seconds": anomaly.window_seconds,
            "packet_count": anomaly.packet_count,
            "features": anomaly.features,
            "contributing_features": list(anomaly.contributing_features),
        },
    )


def _normalize_suricata_record(raw: dict[str, Any]) -> NormalizedEvent | None:
    event_type = str(raw.get("event_type", "")).strip().lower()
    if not event_type or event_type == "stats":
        return None

    ts = _safe_parse_timestamp(raw.get("timestamp"))
    if ts is None:
        return None
    src_ip = str(raw.get("src_ip", "")).strip()
    dest_ip = str(raw.get("dest_ip", "")).strip()
    if not src_ip:
        return None

    src_port = _safe_int(raw.get("src_port"))
    dest_port = _safe_int(raw.get("dest_port"))
    proto = str(raw.get("proto", "")).upper() or "UNKNOWN"
    flow_id = _safe_int(raw.get("flow_id"))

    if event_type == "alert":
        alert_raw = raw.get("alert")
        alert_obj = alert_raw if isinstance(alert_raw, dict) else {}
        sid = _safe_int(alert_obj.get("signature_id"))
        signature = str(alert_obj.get("signature", "Suricata Alert"))
        severity = Severity.from_suricata(alert_obj.get("severity"))
        metadata_raw = alert_obj.get("metadata")
        metadata = metadata_raw if isinstance(metadata_raw, dict) else None
        mitre = resolve_mitre(metadata=metadata, sid=sid)

        attacker_ip = src_ip
        victim_ip = dest_ip or "0.0.0.0"
        attacker_port = src_port
        victim_port = dest_port
        if _is_reverse_attacker_alert(metadata, sid) and dest_ip:
            attacker_ip, victim_ip = dest_ip, src_ip
            attacker_port, victim_port = dest_port, src_port

        return NormalizedEvent(
            event_id=_deterministic_event_id("suricata_alert", raw),
            timestamp=ts,
            source=EventSource.SURICATA,
            event_type="alert",
            src_ip=attacker_ip,
            dest_ip=victim_ip,
            src_port=attacker_port,
            dest_port=victim_port,
            proto=proto,
            severity=severity,
            signature=signature,
            signature_id=sid,
            flow_id=flow_id,
            mitre=mitre,
            raw_data=raw,
        )

    if event_type in SURICATA_TELEMETRY_TYPES:
        mitre = resolve_mitre(technique_id="T1046")
        return NormalizedEvent(
            event_id=_deterministic_event_id(f"suricata_{event_type}", raw),
            timestamp=ts,
            source=EventSource.SURICATA,
            event_type=event_type,
            src_ip=src_ip,
            dest_ip=dest_ip or "0.0.0.0",
            src_port=src_port,
            dest_port=dest_port,
            proto=proto,
            severity=Severity.INFO,
            signature=f"Suricata {event_type} telemetry",
            flow_id=flow_id,
            mitre=mitre,
            raw_data=raw,
        )

    return None
