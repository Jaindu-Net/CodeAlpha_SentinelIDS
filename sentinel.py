"""Unified SentinelIDS pipeline orchestrator for live capture, PCAP replay, and CLI ops."""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path
import threading
from typing import Any

from core.config import SentinelSettings, load_allowlist, load_settings
from core.logging_utils import get_logger
from core.models import HoneypotHit, NormalizedEvent, Severity
from correlation.engine import CorrelationEngine
from correlation.eve_tailer import MultiFileTailer, read_replay_events
from correlation.normalizer import is_alert_event, normalize_ml_anomaly, normalize_raw_record
from honeypot.server import HoneypotServer
from ml_anomaly.detector import AnomalyDetector
from ml_anomaly.feature_extractor import StreamingFeatureAggregator, WindowFeatures
from ml_anomaly.trainer import save_model_artifacts, train_and_evaluate
from ml_anomaly.feature_extractor import extract_windows_from_records
from response.allowlist import AllowlistGuard
from response.audit import AuditLogger
from response.engine import ResponseEngine
from response.firewall import WindowsFirewallManager
from response.revert_all import revert_session_responses
from storage.repository import ForensicRepository

logger = get_logger("sentinel.orchestrator")


def _normalized_to_honeypot_hit(event: NormalizedEvent) -> HoneypotHit:
    raw = event.raw_data
    return HoneypotHit(
        hit_id=event.event_id,
        timestamp=event.timestamp,
        service=str(raw.get("service", "decoy")),
        src_ip=event.src_ip,
        src_port=event.src_port or 0,
        dest_port=event.dest_port or 0,
        payload_preview=str(raw.get("payload_preview", "")),
        bytes_received=int(raw.get("bytes_received", 0)),
        mitre=event.mitre,
        raw_data=raw,
    )


class SentinelPipeline:
    """Coordinates normalization, ML scoring, correlation, forensic storage, and response."""

    def __init__(
        self,
        settings: SentinelSettings,
        repository: ForensicRepository,
        session_id: str,
        correlation_engine: CorrelationEngine,
        response_engine: ResponseEngine,
        ml_aggregator: StreamingFeatureAggregator | None = None,
        ml_detector: AnomalyDetector | None = None,
    ) -> None:
        self.settings = settings
        self.repo = repository
        self.session_id = session_id
        self.correlation = correlation_engine
        self.response = response_engine
        self.ml_aggregator = ml_aggregator
        self.ml_detector = ml_detector

    def ingest_record(self, source_hint: str, raw: dict[str, Any]) -> None:
        """Process one raw Suricata or honeypot JSON record end-to-end."""
        event = normalize_raw_record(source_hint, raw)
        if event is not None:
            if event.is_honeypot:
                self.repo.insert_honeypot_hit(
                    self.session_id, _normalized_to_honeypot_hit(event)
                )
            elif is_alert_event(event):
                self.repo.insert_raw_alert(self.session_id, event)
                self.response.handle_raw_alert(event)

            for corr in self.correlation.process_event(event):
                self.repo.insert_correlated_alert(corr)
                self.response.handle_correlated_alert(corr)

        if source_hint == "suricata" and self.ml_aggregator and self.ml_detector:
            completed = self.ml_aggregator.add_record(raw)
            self._score_ml_windows(completed)

    def flush_ml(self) -> None:
        """Score any remaining ML feature windows (called at end of replay/shutdown)."""
        if self.ml_aggregator and self.ml_detector:
            self._score_ml_windows(self.ml_aggregator.flush_all())

    def flush_expired_ml(self) -> None:
        """Flush live ML buckets whose window ended at least one full window ago."""
        if self.ml_aggregator and self.ml_detector:
            self._score_ml_windows(self.ml_aggregator.flush_expired())

    def _score_ml_windows(self, windows: list[WindowFeatures]) -> None:
        if not self.ml_detector:
            return
        for win in windows:
            result = self.ml_detector.score_window(win)
            if result is None or not result.is_anomaly:
                continue
            ml_event = normalize_ml_anomaly(result)
            self.repo.insert_raw_alert(self.session_id, ml_event)
            if ml_event.severity.rank >= Severity.HIGH.rank:
                self.response.handle_raw_alert(ml_event)
            for corr in self.correlation.process_event(ml_event):
                self.repo.insert_correlated_alert(corr)
                self.response.handle_correlated_alert(corr)


def _build_runtime_components(
    settings: SentinelSettings,
    mode: str,
    target_label: str,
    force_dry_run: bool,
    model_path: Path | None = None,
) -> tuple[ForensicRepository, ResponseEngine, SentinelPipeline, str]:
    repo = ForensicRepository(settings.storage.db_path, settings.storage.busy_timeout_ms)
    effective_dry_run = True if force_dry_run else settings.response.dry_run
    session_id = repo.create_session(
        mode=mode,
        interface_or_pcap=target_label,
        dry_run=effective_dry_run,
    )

    allowlist = AllowlistGuard(load_allowlist(settings.response.allowlist_path))
    audit = AuditLogger(settings.response.audit_log_path, repository=repo)
    effective_resp_cfg = type(settings.response)(
        dry_run=effective_dry_run,
        quarantine_ttl_minutes=settings.response.quarantine_ttl_minutes,
        audit_log_path=settings.response.audit_log_path,
        firewall_rule_group=settings.response.firewall_rule_group,
        notifications_enabled=settings.response.notifications_enabled and (mode == "live"),
        allowlist_path=settings.response.allowlist_path,
    )
    firewall = WindowsFirewallManager(
        allowlist=allowlist,
        rule_group=effective_resp_cfg.firewall_rule_group,
        dry_run=effective_dry_run,
    )
    resp_engine = ResponseEngine(
        config=effective_resp_cfg,
        session_id=session_id,
        allowlist=allowlist,
        audit_logger=audit,
        firewall=firewall,
    )
    corr_engine = CorrelationEngine(settings.correlation, session_id=session_id)

    ml_agg: StreamingFeatureAggregator | None = None
    ml_det: AnomalyDetector | None = None
    if settings.ml_anomaly.enabled:
        resolved_model = model_path or settings.ml_anomaly.model_path
        ml_det = AnomalyDetector.from_model_path(
            resolved_model,
            min_packets_per_window=settings.ml_anomaly.min_packets_per_window,
        )
        if ml_det is not None:
            ml_agg = StreamingFeatureAggregator(window_seconds=settings.ml_anomaly.window_seconds)

    pipeline = SentinelPipeline(
        settings=settings,
        repository=repo,
        session_id=session_id,
        correlation_engine=corr_engine,
        response_engine=resp_engine,
        ml_aggregator=ml_agg,
        ml_detector=ml_det,
    )
    return repo, resp_engine, pipeline, session_id


def run_replay(
    settings: SentinelSettings,
    eve_path: Path | str,
    honeypot_path: Path | str | None = None,
    model_path: Path | str | None = None,
) -> str:
    """Ingest a Suricata PCAP replay eve.json deterministically into SQLite."""
    resolved_eve = Path(eve_path).resolve()
    resolved_hp = Path(honeypot_path).resolve() if honeypot_path else None
    resolved_model = Path(model_path).resolve() if model_path else None

    repo, _, pipeline, session_id = _build_runtime_components(
        settings=settings,
        mode="replay",
        target_label=str(resolved_eve),
        force_dry_run=True,
        model_path=resolved_model,
    )
    try:
        records = read_replay_events(resolved_eve, resolved_hp)
        for source_hint, raw in records:
            pipeline.ingest_record(source_hint, raw)
        pipeline.flush_ml()
        logger.info(
            "Replay complete for %s (%d records) -> session %s",
            resolved_eve.name,
            len(records),
            session_id,
        )
    finally:
        repo.close_session(session_id)
    return session_id


def _start_honeypot_thread(
    settings: SentinelSettings,
    stop_event: threading.Event,
) -> threading.Thread:
    hp_server = HoneypotServer(
        config=settings.honeypot,
        log_path=settings.ingestion.honeypot_log_path,
    )

    async def _runner() -> None:
        await hp_server.start()
        try:
            while not stop_event.is_set():
                await asyncio.sleep(0.25)
        finally:
            await hp_server.stop()

    thread = threading.Thread(target=lambda: asyncio.run(_runner()), daemon=True)
    thread.start()
    return thread


def run_live(
    settings: SentinelSettings,
    enable_active_response: bool = False,
    with_honeypot: bool = True,
    start_at_end: bool = False,
    stop_event: threading.Event | None = None,
) -> str:
    """Run SentinelIDS live monitoring loop until interrupted."""
    force_dry = not enable_active_response
    repo, resp_engine, pipeline, session_id = _build_runtime_components(
        settings=settings,
        mode="live",
        target_label=settings.suricata.interface,
        force_dry_run=force_dry,
    )
    local_stop = stop_event or threading.Event()
    hp_thread: threading.Thread | None = None

    logger.info(
        "SentinelIDS live session %s started (dry_run=%s, honeypot=%s, eve=%s)",
        session_id,
        resp_engine.config.dry_run,
        with_honeypot and settings.honeypot.enabled,
        settings.suricata.eve_log_path,
    )

    tailer = MultiFileTailer(
        sources={
            settings.suricata.eve_log_path: "suricata",
            settings.ingestion.honeypot_log_path: "honeypot",
        },
        poll_interval_seconds=settings.ingestion.poll_interval_seconds,
        start_at_end=start_at_end,
    )
    if with_honeypot and settings.honeypot.enabled:
        hp_thread = _start_honeypot_thread(settings, local_stop)

    resp_engine.start_reaper(interval_seconds=10.0)
    try:
        for source_hint, raw in tailer.stream(local_stop, on_idle=pipeline.flush_expired_ml):
            try:
                pipeline.ingest_record(source_hint, raw)
            except Exception as exc:
                logger.exception("Error ingesting %s record (skipping): %s", source_hint, exc)
    except KeyboardInterrupt:
        logger.info("Shutdown requested via KeyboardInterrupt.")
        local_stop.set()
    finally:
        local_stop.set()
        pipeline.flush_ml()
        resp_engine.stop_reaper()
        if hp_thread is not None:
            hp_thread.join(timeout=3.0)
        repo.close_session(session_id)
        logger.info("Session %s closed.", session_id)

    return session_id


def main() -> None:
    parser = argparse.ArgumentParser(description="SentinelIDS Unified CLI")
    parser.add_argument("--settings", default="config/settings.yaml", help="Path to settings.yaml")
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run", help="Run SentinelIDS in live or replay mode")
    run_p.add_argument("--mode", choices=("live", "replay"), default="live")
    run_p.add_argument("--eve", default=None, help="Path to eve.json (required for replay)")
    run_p.add_argument("--honeypot-log", default=None, help="Optional honeypot JSONL for replay")
    run_p.add_argument("--no-honeypot", action="store_true", help="Disable embedded honeypot")
    run_p.add_argument("--from-end", action="store_true", help="Tail live logs from current EOF")
    run_p.add_argument(
        "--enable-active-response",
        action="store_true",
        help="Allow live Windows Firewall rules if settings.response.dry_run is false",
    )

    sub.add_parser("honeypot", help="Run standalone local defensive honeypot")

    train_p = sub.add_parser("train-ml", help="Train Isolation Forest on benign eve.json baseline")
    train_p.add_argument("--eve", required=True, help="Baseline eve.json path")

    rev_p = sub.add_parser("revert", help="Invoke emergency kill switch")
    rev_p.add_argument("--all-sessions", action="store_true")
    rev_p.add_argument("--live", action="store_true")

    args = parser.parse_args()
    settings = load_settings(args.settings)

    if args.command == "run":
        if args.mode == "replay":
            eve_target = args.eve or str(settings.suricata.eve_log_path)
            sid = run_replay(settings, eve_target, args.honeypot_log)
            print(f"[SentinelIDS] Replay session stored: {sid}")
        else:
            sid = run_live(
                settings,
                enable_active_response=args.enable_active_response,
                with_honeypot=not args.no_honeypot,
                start_at_end=args.from_end,
            )
            print(f"[SentinelIDS] Live session ended: {sid}")
    elif args.command == "honeypot":
        server = HoneypotServer(settings.honeypot, settings.ingestion.honeypot_log_path)
        try:
            asyncio.run(server.serve_forever())
        except KeyboardInterrupt:
            pass
    elif args.command == "train-ml":
        records = [raw for _, raw in read_replay_events(args.eve)]
        windows = extract_windows_from_records(
            records, window_seconds=settings.ml_anomaly.window_seconds
        )
        bundle, metrics = train_and_evaluate(windows, settings.ml_anomaly)
        save_model_artifacts(
            bundle,
            metrics,
            settings.ml_anomaly.model_path,
            settings.ml_anomaly.metrics_path,
        )
        print(
            f"[SentinelIDS] ML model saved ({metrics['total_windows']} windows, "
            f"FPR={metrics['measured_false_positive_rate']:.2%})"
        )
    elif args.command == "revert":
        repo = ForensicRepository(settings.storage.db_path, settings.storage.busy_timeout_ms)
        audit = AuditLogger(settings.response.audit_log_path, repository=repo)
        allowlist = AllowlistGuard(load_allowlist(settings.response.allowlist_path))
        fw = WindowsFirewallManager(
            allowlist,
            rule_group=settings.response.firewall_rule_group,
            dry_run=settings.response.dry_run and not args.live,
        )
        sessions = repo.list_sessions()
        if not sessions and not args.all_sessions:
            print("[SentinelIDS Kill Switch] No sessions stored; nothing to revert.")
            return
        latest_sid = sessions[0]["session_id"] if sessions else None
        target_sid = None if args.all_sessions else latest_sid
        reverted = revert_session_responses(
            repo, audit, fw, session_id=target_sid, include_dry_run_records=True
        )
        print(f"[SentinelIDS Kill Switch] Reverted {len(reverted)} action(s).")


if __name__ == "__main__":
    main()
