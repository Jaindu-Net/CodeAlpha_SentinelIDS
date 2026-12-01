"""Immutable append-only audit logger with synchronous flush/fsync before enforcement."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import threading
from typing import Any

from core.models import AuditRecord, format_utc_iso
from storage.repository import ForensicRepository


class AuditLogger:
    """Writes immutable JSONL + SQLite audit entries prior to any automated response."""

    def __init__(
        self,
        audit_log_path: Path | str,
        repository: ForensicRepository | None = None,
    ) -> None:
        self.audit_log_path = Path(audit_log_path)
        self.repository = repository
        self._lock = threading.Lock()
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)

    def _append_jsonl_sync(self, payload: dict[str, Any]) -> None:
        line = json.dumps(payload, default=str) + "\n"
        with self._lock:
            with self.audit_log_path.open("a", encoding="utf-8") as handle:
                handle.write(line)
                handle.flush()
                os.fsync(handle.fileno())

    def record_pre_execution_intent(self, record: AuditRecord) -> None:
        """Persist immutable intent record to JSONL and SQLite BEFORE executing action."""
        payload = {
            "event": "intent",
            "audit_uuid": record.audit_uuid,
            "session_id": record.session_id,
            "timestamp": format_utc_iso(record.timestamp),
            "trigger_type": record.trigger_type,
            "trigger_id": record.trigger_id,
            "target_ip": record.target_ip,
            "action": record.action,
            "tier": record.tier.value,
            "rule_name": record.rule_name,
            "actor": record.actor,
            "dry_run": record.dry_run,
            "status": record.status,
            "expires_at": format_utc_iso(record.expires_at) if record.expires_at else None,
            "details": record.details,
        }
        self._append_jsonl_sync(payload)
        if self.repository is not None:
            self.repository.insert_response_intent(record)

    def record_execution_outcome(
        self,
        audit_uuid: str,
        session_id: str,
        target_ip: str,
        action: str,
        actor: str,
        dry_run: bool,
        status: str,
        rule_name: str,
        details: dict[str, Any] | None = None,
        timestamp: datetime | None = None,
    ) -> None:
        """Append immutable outcome entry after response completes or fails."""
        ts = timestamp or datetime.now(timezone.utc)
        payload = {
            "event": "outcome",
            "audit_uuid": audit_uuid,
            "session_id": session_id,
            "timestamp": format_utc_iso(ts),
            "target_ip": target_ip,
            "action": action,
            "actor": actor,
            "dry_run": dry_run,
            "status": status,
            "rule_name": rule_name,
            "details": details or {},
        }
        self._append_jsonl_sync(payload)
        if self.repository is not None:
            self.repository.update_response_status(
                audit_uuid=audit_uuid,
                session_id=session_id,
                target_ip=target_ip,
                action=action,
                actor=actor,
                dry_run=dry_run,
                status=status,
                rule_name=rule_name,
                details=details,
                timestamp=ts,
            )

    def record_reversion(
        self,
        audit_uuid: str,
        session_id: str,
        target_ip: str,
        rule_name: str,
        revert_actor: str,
        dry_run: bool,
        details: dict[str, Any] | None = None,
        timestamp: datetime | None = None,
    ) -> None:
        """Append immutable reversion record for TTL expiry or kill switch."""
        ts = timestamp or datetime.now(timezone.utc)
        payload = {
            "event": "reversion",
            "audit_uuid": audit_uuid,
            "session_id": session_id,
            "timestamp": format_utc_iso(ts),
            "target_ip": target_ip,
            "action": "unblock",
            "actor": revert_actor,
            "dry_run": dry_run,
            "status": "reverted",
            "rule_name": rule_name,
            "details": details or {},
        }
        self._append_jsonl_sync(payload)
        if self.repository is not None:
            self.repository.mark_response_reverted(
                audit_uuid=audit_uuid,
                revert_actor=revert_actor,
                reverted_at=ts,
            )

    def read_all_entries(self) -> list[dict[str, Any]]:
        """Read all JSONL audit records sequentially."""
        if not self.audit_log_path.exists():
            return []
        entries: list[dict[str, Any]] = []
        with self.audit_log_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    parsed = json.loads(stripped)
                    if isinstance(parsed, dict):
                        entries.append(parsed)
                except json.JSONDecodeError:
                    continue
        return entries
