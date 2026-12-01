"""Canonical event, alert, anomaly, honeypot, and audit data models."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any
import uuid


class Severity(str, Enum):
    """Normalized alert and response severity tiers."""

    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        """Return numeric priority rank for severity comparisons."""
        order = {
            Severity.INFO: 0,
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }
        return order[self]

    @classmethod
    def from_suricata(cls, raw_severity: int | str | None) -> "Severity":
        """Map Suricata numeric severity (1=high, 2=medium, 3+=low) to Severity."""
        if raw_severity is None:
            return cls.LOW
        if isinstance(raw_severity, str):
            upper = raw_severity.strip().upper()
            if upper in cls.__members__:
                return cls[upper]
            try:
                raw_severity = int(upper)
            except ValueError:
                return cls.LOW

        if raw_severity <= 1:
            return cls.HIGH
        if raw_severity == 2:
            return cls.MEDIUM
        return cls.LOW


class EventSource(str, Enum):
    """Origin subsystem for normalized pipeline events."""

    SURICATA = "suricata"
    HONEYPOT = "honeypot"
    ML_ANOMALY = "ml_anomaly"
    CORRELATION = "correlation"
    RESPONSE = "response"


def parse_utc_timestamp(value: str | datetime | None) -> datetime:
    """Parse an ISO-8601 timestamp or datetime into a UTC-aware datetime."""
    if value is None:
        return datetime.now(timezone.utc)
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Invalid timestamp value: {value!r}")

    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def format_utc_iso(dt: datetime) -> str:
    """Format a datetime as canonical UTC ISO-8601 string for sortable SQLite storage."""
    utc_dt = parse_utc_timestamp(dt)
    return utc_dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass(frozen=True, slots=True)
class MitreTag:
    """MITRE ATT&CK tactic and technique metadata attached to an alert or rule."""

    tactic_id: str
    tactic_name: str
    technique_id: str
    technique_name: str
    reference_url: str = ""


@dataclass(frozen=True, slots=True)
class NormalizedEvent:
    """Canonical event normalized from Suricata eve.json, Honeypot, or ML detector."""

    timestamp: datetime
    source: EventSource
    event_type: str
    src_ip: str
    dest_ip: str
    src_port: int | None
    dest_port: int | None
    proto: str
    severity: Severity
    signature: str
    mitre: MitreTag
    event_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    signature_id: int | None = None
    flow_id: int | None = None
    is_honeypot: bool = False
    raw_data: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class CorrelatedAlert:
    """Escalated multi-stage alert emitted by the correlation engine."""

    session_id: str
    timestamp: datetime
    rule_id: str
    rule_name: str
    src_ip: str
    severity: Severity
    confidence_score: int
    title: str
    description: str
    evidence_event_ids: tuple[str, ...]
    mitre: MitreTag
    alert_uuid: str = field(default_factory=lambda: uuid.uuid4().hex)
    summary: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class AnomalyResult:
    """Window-level behavioral anomaly evaluation from the Isolation Forest layer."""

    timestamp: datetime
    src_ip: str
    is_anomaly: bool
    anomaly_score: float
    window_seconds: int
    packet_count: int
    features: dict[str, float]
    contributing_features: tuple[tuple[str, float], ...]
    mitre: MitreTag


@dataclass(frozen=True, slots=True)
class HoneypotHit:
    """Captured interaction from a local defensive deception listener."""

    timestamp: datetime
    service: str
    src_ip: str
    src_port: int
    dest_port: int
    payload_preview: str
    bytes_received: int
    mitre: MitreTag
    hit_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    raw_data: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ResponseDecision:
    """Action plan produced by the response engine before execution."""

    target_ip: str
    tier: Severity
    action: str
    reason: str
    trigger_type: str
    trigger_id: str
    dry_run: bool
    allowed_to_execute: bool
    block_reason: str = ""


@dataclass(frozen=True, slots=True)
class AuditRecord:
    """Immutable append-only audit entry for automated and manual response actions."""

    audit_uuid: str
    session_id: str
    timestamp: datetime
    trigger_type: str
    trigger_id: str
    target_ip: str
    action: str
    tier: Severity
    rule_name: str
    actor: str
    dry_run: bool
    status: str
    expires_at: datetime | None = None
    details: dict[str, Any] = field(default_factory=dict)
