"""Multi-stage correlation engine chaining weak signals into escalated ATT&CK alerts."""

from __future__ import annotations

from datetime import datetime

from core.config import CorrelationConfig
from core.mitre import resolve_mitre
from core.models import CorrelatedAlert, EventSource, NormalizedEvent, Severity
from correlation.window_store import HostWindowStore

_RECON_TECHNIQUES = frozenset({"T1018", "T1046", "T1595", "T1595.001", "T1595.002", "T1595.003"})
_CREDENTIAL_TECHNIQUES = frozenset({"T1110", "T1110.001", "T1040", "T1552", "T1552.001"})
_DOS_TECHNIQUES = frozenset({"T1498", "T1498.001", "T1498.002"})
_STAGE_TECHNIQUES = _RECON_TECHNIQUES | _CREDENTIAL_TECHNIQUES | frozenset({"T1190"})


def _base_tech(ev: NormalizedEvent) -> str:
    return ev.mitre.technique_id.split(".", maxsplit=1)[0]


def _is_suricata_alert(ev: NormalizedEvent) -> bool:
    return ev.source is EventSource.SURICATA and ev.event_type == "alert"


def _is_recon_signal(ev: NormalizedEvent) -> bool:
    return _is_suricata_alert(ev) and (
        ev.mitre.technique_id in _RECON_TECHNIQUES or _base_tech(ev) in _RECON_TECHNIQUES
    )


def _is_credential_signal(ev: NormalizedEvent) -> bool:
    return _is_suricata_alert(ev) and (
        ev.mitre.technique_id in _CREDENTIAL_TECHNIQUES or _base_tech(ev) in _CREDENTIAL_TECHNIQUES
    )


def _is_c2_or_exfil_signal(ev: NormalizedEvent) -> bool:
    return _is_suricata_alert(ev) and (
        ev.mitre.technique_id in {"T1071.004", "T1071", "T1040", "T1048.003"}
    )


def _is_dos_signal(ev: NormalizedEvent) -> bool:
    return _is_suricata_alert(ev) and (
        ev.mitre.technique_id in _DOS_TECHNIQUES or _base_tech(ev) in _DOS_TECHNIQUES
    )


class CorrelationEngine:
    """Evaluates multi-stage rules over event-time per-host rolling windows."""

    def __init__(self, config: CorrelationConfig, session_id: str) -> None:
        self.config = config
        self.session_id = session_id
        self.store = HostWindowStore(max_window_seconds=config.max_window_seconds)
        self._last_fired: dict[tuple[str, str], datetime] = {}

    def process_event(self, event: NormalizedEvent) -> list[CorrelatedAlert]:
        """Ingest one normalized event and return any newly escalated alerts."""
        self.store.add(event)
        escalated: list[CorrelatedAlert] = []

        evaluators = (
            self._eval_corr_001,
            self._eval_corr_002,
            self._eval_corr_003,
            self._eval_corr_004,
            self._eval_corr_005,
        )
        for evaluator in evaluators:
            alert = evaluator(event)
            key = (alert.rule_id, event.src_ip) if alert is not None else None
            if alert is not None and key is not None and not self._in_cooldown(
                alert.rule_id, event.src_ip, event.timestamp
            ):
                prev = self._last_fired.get(key)
                self._last_fired[key] = (
                    event.timestamp if prev is None else max(prev, event.timestamp)
                )
                escalated.append(alert)

        if len(self._last_fired) > 512:
            self._prune_cooldowns(event.timestamp)

        return escalated

    def _in_cooldown(self, rule_id: str, src_ip: str, now_ts: datetime) -> bool:
        previous = self._last_fired.get((rule_id, src_ip))
        if previous is None:
            return False
        elapsed = (now_ts - previous).total_seconds()
        return abs(elapsed) < self.config.cooldown_seconds

    def _prune_cooldowns(self, reference_ts: datetime) -> None:
        cutoff = self.config.cooldown_seconds
        stale_keys = [
            key
            for key, ts in self._last_fired.items()
            if (reference_ts - ts).total_seconds() >= cutoff
        ]
        for key in stale_keys:
            self._last_fired.pop(key, None)

    def _eval_corr_001(self, current: NormalizedEvent) -> CorrelatedAlert | None:
        """CORR-001: Port/active scan followed within 60s by brute-force/credential probe."""
        if not _is_credential_signal(current):
            return None
        prior_recon = self.store.events_in_window(
            current.src_ip,
            self.config.corr_001_window_seconds,
            current.timestamp,
            predicate=lambda ev: ev.event_id != current.event_id and _is_recon_signal(ev),
        )
        if not prior_recon:
            return None

        anchor = prior_recon[-1]
        delta_s = (current.timestamp - anchor.timestamp).total_seconds()
        return CorrelatedAlert(
            session_id=self.session_id,
            timestamp=current.timestamp,
            rule_id="CORR-001",
            rule_name="Likely Active Intrusion Attempt",
            src_ip=current.src_ip,
            severity=Severity.HIGH,
            confidence_score=85,
            title=f"Likely Active Intrusion Attempt from {current.src_ip}",
            description=(
                f"Host {current.src_ip} performed {anchor.signature} "
                f"({anchor.mitre.technique_id}) followed {delta_s:.1f}s later "
                f"by {current.signature} ({current.mitre.technique_id})."
            ),
            evidence_event_ids=(anchor.event_id, current.event_id),
            mitre=resolve_mitre(technique_id="T1110"),
            summary={
                "window_seconds": self.config.corr_001_window_seconds,
                "delta_seconds": round(delta_s, 2),
                "stage_1_technique": anchor.mitre.technique_id,
                "stage_2_technique": current.mitre.technique_id,
            },
        )

    def _eval_corr_002(self, current: NormalizedEvent) -> CorrelatedAlert | None:
        """CORR-002: Honeypot hit combined with real-host probe from same source within 120s."""
        window_s = self.config.corr_002_window_seconds
        if _is_suricata_alert(current) and not current.is_honeypot:
            hp_hits = self.store.events_in_window(
                current.src_ip,
                window_s,
                current.timestamp,
                predicate=lambda ev: ev.is_honeypot,
            )
            if not hp_hits:
                return None
            anchor, follow = hp_hits[-1], current
            sequence_note = "Honeypot trap hit followed by real-host alert"
        elif current.is_honeypot:
            real_alerts = self.store.events_in_window(
                current.src_ip,
                window_s,
                current.timestamp,
                predicate=lambda ev: _is_suricata_alert(ev) and not ev.is_honeypot,
            )
            if not real_alerts:
                return None
            anchor, follow = real_alerts[-1], current
            sequence_note = "Real-host alert followed by honeypot trap hit"
        else:
            return None

        delta_s = (follow.timestamp - anchor.timestamp).total_seconds()
        return CorrelatedAlert(
            session_id=self.session_id,
            timestamp=current.timestamp,
            rule_id="CORR-002",
            rule_name="Confirmed Hostile Reconnaissance",
            src_ip=current.src_ip,
            severity=Severity.CRITICAL,
            confidence_score=95,
            title=f"Confirmed Hostile Reconnaissance from {current.src_ip}",
            description=(
                f"{sequence_note}: {anchor.signature} and {follow.signature} "
                f"within {delta_s:.1f}s (zero legitimate clients touch decoy ports)."
            ),
            evidence_event_ids=(anchor.event_id, follow.event_id),
            mitre=resolve_mitre(technique_id="T1595"),
            summary={
                "window_seconds": window_s,
                "delta_seconds": round(delta_s, 2),
                "honeypot_event_id": anchor.event_id if anchor.is_honeypot else follow.event_id,
                "suricata_event_id": follow.event_id if anchor.is_honeypot else anchor.event_id,
            },
        )

    def _eval_corr_003(self, current: NormalizedEvent) -> CorrelatedAlert | None:
        """CORR-003: Probe/brute-force/honeypot followed by C2 DNS or plaintext cred staging."""
        if not _is_c2_or_exfil_signal(current):
            return None
        window_s = self.config.corr_003_window_seconds
        priors = self.store.events_in_window(
            current.src_ip,
            window_s,
            current.timestamp,
            predicate=lambda ev: ev.event_id != current.event_id
            and (
                ev.is_honeypot
                or (_is_suricata_alert(ev) and _base_tech(ev) in _STAGE_TECHNIQUES)
            ),
        )
        if not priors:
            return None

        anchor = priors[-1]
        delta_s = (current.timestamp - anchor.timestamp).total_seconds()
        return CorrelatedAlert(
            session_id=self.session_id,
            timestamp=current.timestamp,
            rule_id="CORR-003",
            rule_name="Post-Probe C2 or Credential Staging",
            src_ip=current.src_ip,
            severity=Severity.HIGH,
            confidence_score=85,
            title=f"Post-Probe C2 / Exfiltration Signal from {current.src_ip}",
            description=(
                f"Prior suspicious activity ({anchor.signature}) was followed {delta_s:.1f}s later "
                f"by {current.signature} ({current.mitre.technique_id})."
            ),
            evidence_event_ids=(anchor.event_id, current.event_id),
            mitre=resolve_mitre(technique_id=current.mitre.technique_id),
            summary={
                "window_seconds": window_s,
                "delta_seconds": round(delta_s, 2),
                "prior_signature": anchor.signature,
            },
        )

    def _eval_corr_004(self, current: NormalizedEvent) -> CorrelatedAlert | None:
        """CORR-004: ML behavioral anomaly paired with multi-port fan-out or weak Suricata alert."""
        window_s = self.config.corr_004_window_seconds
        if current.source is EventSource.ML_ANOMALY:
            ml_event = current
            support = self.store.events_in_window(
                current.src_ip,
                window_s,
                current.timestamp,
                predicate=lambda ev: ev.event_id != current.event_id
                and ev.source is EventSource.SURICATA,
            )
        elif current.source is EventSource.SURICATA:
            ml_events = self.store.events_in_window(
                current.src_ip,
                window_s,
                current.timestamp,
                predicate=lambda ev: ev.source is EventSource.ML_ANOMALY,
            )
            if not ml_events:
                return None
            ml_event = ml_events[-1]
            support = [current]
        else:
            return None

        unique_ports = self.store.unique_dest_ports(current.src_ip, window_s, current.timestamp)
        has_alert = any(ev.event_type == "alert" for ev in support)
        if not has_alert and len(unique_ports) < self.config.corr_004_min_unique_ports:
            return None

        evidence = (ml_event.event_id, *(ev.event_id for ev in support[-3:]))
        return CorrelatedAlert(
            session_id=self.session_id,
            timestamp=current.timestamp,
            rule_id="CORR-004",
            rule_name="Behavioral Anomaly + Weak Signal Escalation",
            src_ip=current.src_ip,
            severity=Severity.HIGH,
            confidence_score=80,
            title=f"Correlated ML + Network Anomaly for {current.src_ip}",
            description=(
                f"Isolation Forest flagged {current.src_ip} alongside "
                f"{len(unique_ports)} distinct ports / {len(support)} Suricata events "
                f"in {window_s}s."
            ),
            evidence_event_ids=evidence,
            mitre=resolve_mitre(technique_id="T1046"),
            summary={
                "window_seconds": window_s,
                "unique_ports": len(unique_ports),
                "supporting_events": len(support),
            },
        )

    def _eval_corr_005(self, current: NormalizedEvent) -> CorrelatedAlert | None:
        """CORR-005: Volumetric DoS signature confirmed by ML anomaly within 30s."""
        window_s = self.config.corr_005_window_seconds
        if _is_dos_signal(current):
            ml_matches = self.store.events_in_window(
                current.src_ip,
                window_s,
                current.timestamp,
                predicate=lambda ev: ev.source is EventSource.ML_ANOMALY,
            )
            if not ml_matches:
                return None
            dos_ev, ml_ev = current, ml_matches[-1]
        elif current.source is EventSource.ML_ANOMALY:
            dos_matches = self.store.events_in_window(
                current.src_ip,
                window_s,
                current.timestamp,
                predicate=_is_dos_signal,
            )
            if not dos_matches:
                return None
            dos_ev, ml_ev = dos_matches[-1], current
        else:
            return None

        return CorrelatedAlert(
            session_id=self.session_id,
            timestamp=current.timestamp,
            rule_id="CORR-005",
            rule_name="Confirmed Volumetric Flood Attack",
            src_ip=current.src_ip,
            severity=Severity.CRITICAL,
            confidence_score=90,
            title=f"Confirmed Volumetric Flood from {current.src_ip}",
            description=(
                f"DoS threshold signature ({dos_ev.signature}) corroborated by "
                f"ML traffic outlier ({ml_ev.signature}) within {window_s}s."
            ),
            evidence_event_ids=(dos_ev.event_id, ml_ev.event_id),
            mitre=resolve_mitre(technique_id="T1498.001"),
            summary={"window_seconds": window_s},
        )
