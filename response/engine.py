"""Tiered automated response orchestrator with audit-first guarantees and TTL expiry."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import threading
import uuid

from core.config import ResponseConfig
from core.logging_utils import get_logger
from core.models import AuditRecord, CorrelatedAlert, NormalizedEvent, Severity
from response.allowlist import AllowlistGuard, ProtectedHostError
from response.audit import AuditLogger
from response.firewall import WindowsFirewallManager
from response.notifier import send_desktop_notification

logger = get_logger("sentinel.response.engine")


class ResponseEngine:
    """Routes alerts through LOG -> NOTIFY -> QUARANTINE tiers with immutable audit-first writes."""

    def __init__(
        self,
        config: ResponseConfig,
        session_id: str,
        allowlist: AllowlistGuard,
        audit_logger: AuditLogger,
        firewall: WindowsFirewallManager,
    ) -> None:
        self.config = config
        self.session_id = session_id
        self.allowlist = allowlist
        self.audit = audit_logger
        self.firewall = firewall
        self._active_blocks: dict[str, dict[str, object]] = {}
        self._lock = threading.Lock()
        self._reaper_stop = threading.Event()
        self._reaper_thread: threading.Thread | None = None

    def handle_correlated_alert(self, alert: CorrelatedAlert) -> AuditRecord:
        """Process an escalated correlation alert according to its severity tier."""
        return self._dispatch_response(
            target_ip=alert.src_ip,
            severity=alert.severity,
            trigger_type="correlated_alert",
            trigger_id=alert.alert_uuid,
            summary_title=alert.title,
            summary_desc=alert.description,
        )

    def handle_raw_alert(self, event: NormalizedEvent) -> AuditRecord | None:
        """Optionally notify/log high-severity standalone Suricata alerts (e.g. direct DoS)."""
        if event.severity.rank < Severity.HIGH.rank:
            return None
        return self._dispatch_response(
            target_ip=event.src_ip,
            severity=event.severity,
            trigger_type="raw_alert",
            trigger_id=event.event_id,
            summary_title=event.signature,
            summary_desc=(
                f"{event.mitre.tactic_name} ({event.mitre.technique_id}) from {event.src_ip}"
            ),
        )

    def _dispatch_response(
        self,
        target_ip: str,
        severity: Severity,
        trigger_type: str,
        trigger_id: str,
        summary_title: str,
        summary_desc: str,
    ) -> AuditRecord:
        now = datetime.now(timezone.utc)
        audit_uuid = uuid.uuid4().hex

        if severity.rank <= Severity.LOW.rank:
            record = AuditRecord(
                audit_uuid=audit_uuid,
                session_id=self.session_id,
                timestamp=now,
                trigger_type=trigger_type,
                trigger_id=trigger_id,
                target_ip=target_ip,
                action="log_only",
                tier=severity,
                rule_name="none",
                actor="automated",
                dry_run=self.config.dry_run,
                status="logged",
                details={"title": summary_title},
            )
            self.audit.record_pre_execution_intent(record)
            return record

        if severity is Severity.MEDIUM:
            send_desktop_notification(
                f"SentinelIDS MEDIUM: {summary_title}",
                summary_desc,
                enabled=self.config.notifications_enabled,
            )
            record = AuditRecord(
                audit_uuid=audit_uuid,
                session_id=self.session_id,
                timestamp=now,
                trigger_type=trigger_type,
                trigger_id=trigger_id,
                target_ip=target_ip,
                action="notify",
                tier=severity,
                rule_name="none",
                actor="automated",
                dry_run=self.config.dry_run,
                status="notified",
                details={"title": summary_title},
            )
            self.audit.record_pre_execution_intent(record)
            return record

        # HIGH / CRITICAL -> Quarantine candidate.
        send_desktop_notification(
            f"SentinelIDS {severity.value}: {summary_title}",
            summary_desc,
            enabled=self.config.notifications_enabled,
        )

        self._sync_active_blocks_with_db()
        is_duplicate = False
        with self._lock:
            is_duplicate = target_ip in self._active_blocks

        if is_duplicate:
            record = AuditRecord(
                audit_uuid=audit_uuid,
                session_id=self.session_id,
                timestamp=now,
                trigger_type=trigger_type,
                trigger_id=trigger_id,
                target_ip=target_ip,
                action="quarantine_skipped_duplicate",
                tier=severity,
                rule_name="none",
                actor="automated",
                dry_run=self.config.dry_run,
                status="deduplicated",
                details={"reason": "Host already quarantined in current session"},
            )
            self.audit.record_pre_execution_intent(record)
            return record

        protected, protect_reason = self.allowlist.is_protected(
            target_ip, require_discovery_for_live=not self.config.dry_run
        )
        if protected:
            record = AuditRecord(
                audit_uuid=audit_uuid,
                session_id=self.session_id,
                timestamp=now,
                trigger_type=trigger_type,
                trigger_id=trigger_id,
                target_ip=target_ip,
                action="quarantine_refused_allowlist",
                tier=severity,
                rule_name="none",
                actor="automated",
                dry_run=self.config.dry_run,
                status="blocked_by_allowlist",
                details={"reason": protect_reason, "title": summary_title},
            )
            self.audit.record_pre_execution_intent(record)
            logger.info("Allowlist prevented quarantine on %s: %s", target_ip, protect_reason)
            return record

        in_rule, out_rule = self.firewall.build_rule_names(self.session_id, target_ip)
        combined_rule_name = f"{in_rule},{out_rule}"
        expires_at = now + timedelta(minutes=self.config.quarantine_ttl_minutes)

        # MANDATORY AUDIT-FIRST WRITE before firewall invocation.
        intent_record = AuditRecord(
            audit_uuid=audit_uuid,
            session_id=self.session_id,
            timestamp=now,
            trigger_type=trigger_type,
            trigger_id=trigger_id,
            target_ip=target_ip,
            action="quarantine",
            tier=severity,
            rule_name=combined_rule_name,
            actor="automated",
            dry_run=self.config.dry_run,
            status="intent_pending",
            expires_at=expires_at,
            details={"title": summary_title},
        )
        self.audit.record_pre_execution_intent(intent_record)

        try:
            final_status, rule_pair, msg = self.firewall.block_ip(target_ip, self.session_id)
        except ProtectedHostError as exc:
            final_status, rule_pair, msg = "blocked_by_allowlist", (in_rule, out_rule), str(exc)
        except Exception as exc:
            final_status, rule_pair, msg = "failed", (in_rule, out_rule), str(exc)

        self.audit.record_execution_outcome(
            audit_uuid=audit_uuid,
            session_id=self.session_id,
            target_ip=target_ip,
            action="quarantine",
            actor="automated",
            dry_run=self.config.dry_run,
            status=final_status,
            rule_name=combined_rule_name,
            details={"message": msg, "rules": list(rule_pair)},
        )

        if final_status in ("executed", "dry_run"):
            with self._lock:
                self._active_blocks[target_ip] = {
                    "audit_uuid": audit_uuid,
                    "rule_names": rule_pair,
                    "expires_at": expires_at,
                    "status": final_status,
                }

        return AuditRecord(
            audit_uuid=audit_uuid,
            session_id=self.session_id,
            timestamp=now,
            trigger_type=trigger_type,
            trigger_id=trigger_id,
            target_ip=target_ip,
            action="quarantine",
            tier=severity,
            rule_name=combined_rule_name,
            actor="automated",
            dry_run=self.config.dry_run,
            status=final_status,
            expires_at=expires_at,
            details={"message": msg},
        )

    def _sync_active_blocks_with_db(self) -> None:
        """Drop cached active blocks that were externally reverted (e.g. kill switch)."""
        repo = self.audit.repository
        if repo is None:
            return
        rows = repo.get_unreverted_quarantines(
            session_id=self.session_id, include_dry_run=True
        )
        still_active = {str(row["audit_uuid"]) for row in rows}
        with self._lock:
            for ip_addr, info in list(self._active_blocks.items()):
                if str(info["audit_uuid"]) not in still_active:
                    self._active_blocks.pop(ip_addr, None)

    def expire_stale_blocks(self, now: datetime | None = None) -> list[str]:
        """Unblock any active quarantines whose TTL has expired."""
        self._sync_active_blocks_with_db()
        current = now or datetime.now(timezone.utc)
        expired_ips: list[str] = []
        with self._lock:
            for ip_addr, info in list(self._active_blocks.items()):
                expires_at = info["expires_at"]
                if isinstance(expires_at, datetime) and expires_at <= current:
                    expired_ips.append(ip_addr)

        reverted: list[str] = []
        for ip_addr in expired_ips:
            with self._lock:
                info = self._active_blocks.pop(ip_addr, None)
            if info is None:
                continue
            rule_pair = tuple(str(r) for r in info["rule_names"])  # type: ignore[arg-type]
            ok, msg = self.firewall.unblock_rule_names(rule_pair)
            self.audit.record_reversion(
                audit_uuid=str(info["audit_uuid"]),
                session_id=self.session_id,
                target_ip=ip_addr,
                rule_name=",".join(rule_pair),
                revert_actor="automated_ttl_expiry",
                dry_run=self.config.dry_run,
                details={"ok": ok, "message": msg},
                timestamp=current,
            )
            reverted.append(ip_addr)
        return reverted

    def start_reaper(self, interval_seconds: float = 10.0) -> None:
        """Start background daemon thread checking block TTL expiration."""
        if self._reaper_thread is not None:
            return

        def _loop() -> None:
            while not self._reaper_stop.wait(timeout=interval_seconds):
                try:
                    self.expire_stale_blocks()
                except Exception as exc:
                    logger.exception("Error in quarantine TTL reaper: %s", exc)

        self._reaper_thread = threading.Thread(target=_loop, daemon=True)
        self._reaper_thread.start()

    def stop_reaper(self) -> None:
        """Stop background TTL expiration thread."""
        self._reaper_stop.set()
        if self._reaper_thread is not None:
            self._reaper_thread.join(timeout=2.0)
            self._reaper_thread = None
