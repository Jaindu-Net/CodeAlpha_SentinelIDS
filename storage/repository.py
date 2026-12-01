"""SQLite WAL-mode forensic storage repository for SentinelIDS."""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import threading
from typing import Any, Iterator
import uuid

from core.models import (
    AuditRecord,
    CorrelatedAlert,
    HoneypotHit,
    NormalizedEvent,
    format_utc_iso,
)

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"


class ForensicRepository:
    """Thread-safe SQLite forensic store supporting concurrent pipeline writes and UI reads."""

    def __init__(
        self,
        db_path: Path | str,
        busy_timeout_ms: int = 5000,
        initialize: bool = True,
    ) -> None:
        self.db_path = Path(db_path)
        self.busy_timeout_ms = busy_timeout_ms
        self._write_lock = threading.RLock()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        if initialize or not self.schema_exists():
            self.init_schema()

    def schema_exists(self) -> bool:
        """Check quickly if core forensic tables already exist."""
        if not self.db_path.exists():
            return False
        conn = sqlite3.connect(str(self.db_path), timeout=1.0)
        try:
            row = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='scan_sessions'"
            ).fetchone()
            return row is not None
        except sqlite3.Error:
            return False
        finally:
            conn.close()

    @contextmanager
    def _connect(self, write: bool = False) -> Iterator[sqlite3.Connection]:
        """Yield a WAL-configured SQLite connection with explicit commit/rollback."""
        lock_ctx = self._write_lock if write else _NullContext()
        with lock_ctx:
            conn = sqlite3.connect(
                str(self.db_path),
                timeout=max(1.0, self.busy_timeout_ms / 1000.0),
                isolation_level=None if write else "",
            )
            conn.row_factory = sqlite3.Row
            try:
                conn.execute(f"PRAGMA busy_timeout={int(self.busy_timeout_ms)};")
                conn.execute("PRAGMA foreign_keys=ON;")
                conn.execute("PRAGMA journal_mode=WAL;")
                if write:
                    conn.execute("BEGIN IMMEDIATE;")
                yield conn
                if write:
                    conn.execute("COMMIT;")
            except Exception:
                if write:
                    try:
                        conn.execute("ROLLBACK;")
                    except sqlite3.Error:
                        pass
                raise
            finally:
                conn.close()

    def init_schema(self) -> None:
        """Create schema tables, indexes, and timeline view if they do not exist."""
        schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
        with self._write_lock:
            conn = sqlite3.connect(
                str(self.db_path), timeout=max(1.0, self.busy_timeout_ms / 1000.0)
            )
            try:
                conn.execute(f"PRAGMA busy_timeout={int(self.busy_timeout_ms)};")
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("PRAGMA foreign_keys=ON;")
                conn.executescript(schema_sql)
            finally:
                conn.close()

    def create_session(
        self,
        mode: str,
        interface_or_pcap: str,
        dry_run: bool = True,
        suricata_version: str = "",
        notes: str = "",
        session_id: str | None = None,
        started_at: datetime | None = None,
    ) -> str:
        """Create and return a new scan_sessions primary key."""
        if mode not in ("live", "replay"):
            raise ValueError(f"Unsupported session mode: {mode!r}")

        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        sid = session_id or f"{mode}_{stamp}_{uuid.uuid4().hex[:8]}"
        ts = format_utc_iso(started_at or datetime.now(timezone.utc))
        with self._connect(write=True) as conn:
            conn.execute(
                """
                INSERT INTO scan_sessions (
                    session_id, started_at, mode, interface_or_pcap,
                    suricata_version, dry_run, notes
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (sid, ts, mode, interface_or_pcap, suricata_version, int(dry_run), notes),
            )
        return sid

    def close_session(self, session_id: str, ended_at: datetime | None = None) -> None:
        """Mark a scan session as finished."""
        ts = format_utc_iso(ended_at or datetime.now(timezone.utc))
        with self._connect(write=True) as conn:
            conn.execute(
                "UPDATE scan_sessions SET ended_at = ? WHERE session_id = ?",
                (ts, session_id),
            )

    def insert_raw_alert(self, session_id: str, event: NormalizedEvent) -> None:
        """Persist a normalized raw alert or ML anomaly event idempotently."""
        with self._connect(write=True) as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO raw_alerts (
                    event_id, session_id, timestamp, source, event_type,
                    src_ip, src_port, dest_ip, dest_port, proto,
                    signature_id, signature, severity,
                    mitre_tactic_id, mitre_tactic_name,
                    mitre_technique_id, mitre_technique_name, raw_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.event_id,
                    session_id,
                    format_utc_iso(event.timestamp),
                    event.source.value,
                    event.event_type,
                    event.src_ip,
                    event.src_port,
                    event.dest_ip,
                    event.dest_port,
                    event.proto,
                    event.signature_id,
                    event.signature,
                    event.severity.value,
                    event.mitre.tactic_id,
                    event.mitre.tactic_name,
                    event.mitre.technique_id,
                    event.mitre.technique_name,
                    json.dumps(event.raw_data, default=str),
                ),
            )

    def insert_correlated_alert(self, alert: CorrelatedAlert) -> None:
        """Persist an escalated correlation alert."""
        with self._connect(write=True) as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO correlated_alerts (
                    alert_uuid, session_id, timestamp, rule_id, rule_name,
                    src_ip, severity, confidence_score, title, description,
                    evidence_event_ids_json, mitre_tactic_id, mitre_tactic_name,
                    mitre_technique_id, mitre_technique_name, summary_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert.alert_uuid,
                    alert.session_id,
                    format_utc_iso(alert.timestamp),
                    alert.rule_id,
                    alert.rule_name,
                    alert.src_ip,
                    alert.severity.value,
                    alert.confidence_score,
                    alert.title,
                    alert.description,
                    json.dumps(list(alert.evidence_event_ids)),
                    alert.mitre.tactic_id,
                    alert.mitre.tactic_name,
                    alert.mitre.technique_id,
                    alert.mitre.technique_name,
                    json.dumps(alert.summary, default=str),
                ),
            )

    def insert_honeypot_hit(self, session_id: str, hit: HoneypotHit) -> None:
        """Persist a captured local deception hit."""
        with self._connect(write=True) as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO honeypot_hits (
                    hit_id, session_id, timestamp, service, src_ip, src_port,
                    dest_port, payload_preview, bytes_received,
                    mitre_tactic_id, mitre_tactic_name,
                    mitre_technique_id, mitre_technique_name, raw_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    hit.hit_id,
                    session_id,
                    format_utc_iso(hit.timestamp),
                    hit.service,
                    hit.src_ip,
                    hit.src_port,
                    hit.dest_port,
                    hit.payload_preview,
                    hit.bytes_received,
                    hit.mitre.tactic_id,
                    hit.mitre.tactic_name,
                    hit.mitre.technique_id,
                    hit.mitre.technique_name,
                    json.dumps(hit.raw_data, default=str),
                ),
            )

    def insert_response_intent(self, record: AuditRecord) -> None:
        """Persist pre-execution response intent and append immutable SQLite audit row."""
        ts = format_utc_iso(record.timestamp)
        exp = format_utc_iso(record.expires_at) if record.expires_at else None
        details_str = json.dumps(record.details, default=str)
        with self._connect(write=True) as conn:
            conn.execute(
                """
                INSERT INTO responses_taken (
                    audit_uuid, session_id, timestamp, trigger_type, trigger_id,
                    target_ip, action, tier, rule_name, actor, dry_run, status,
                    expires_at, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.audit_uuid,
                    record.session_id,
                    ts,
                    record.trigger_type,
                    record.trigger_id,
                    record.target_ip,
                    record.action,
                    record.tier.value,
                    record.rule_name,
                    record.actor,
                    int(record.dry_run),
                    record.status,
                    exp,
                    details_str,
                ),
            )
            conn.execute(
                """
                INSERT INTO response_audit_log (
                    audit_uuid, session_id, timestamp, target_ip, action,
                    actor, dry_run, status, rule_name, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.audit_uuid,
                    record.session_id,
                    ts,
                    record.target_ip,
                    record.action,
                    record.actor,
                    int(record.dry_run),
                    record.status,
                    record.rule_name,
                    details_str,
                ),
            )

    def update_response_status(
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
        """Record execution outcome in responses_taken and append immutable audit row."""
        ts = format_utc_iso(timestamp or datetime.now(timezone.utc))
        details_str = json.dumps(details or {}, default=str)
        with self._connect(write=True) as conn:
            conn.execute(
                "UPDATE responses_taken SET status = ?, details_json = ? WHERE audit_uuid = ?",
                (status, details_str, audit_uuid),
            )
            conn.execute(
                """
                INSERT INTO response_audit_log (
                    audit_uuid, session_id, timestamp, target_ip, action,
                    actor, dry_run, status, rule_name, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    audit_uuid,
                    session_id,
                    ts,
                    target_ip,
                    action,
                    actor,
                    int(dry_run),
                    status,
                    rule_name,
                    details_str,
                ),
            )

    def mark_response_reverted(
        self,
        audit_uuid: str,
        revert_actor: str,
        reverted_at: datetime | None = None,
    ) -> None:
        """Mark an active quarantine block as reverted and log immutable audit row."""
        ts = format_utc_iso(reverted_at or datetime.now(timezone.utc))
        with self._connect(write=True) as conn:
            row = conn.execute(
                "SELECT session_id, target_ip, rule_name, dry_run "
                "FROM responses_taken WHERE audit_uuid = ?",
                (audit_uuid,),
            ).fetchone()
            conn.execute(
                """
                UPDATE responses_taken
                SET status = 'reverted', reverted_at = ?, revert_actor = ?
                WHERE audit_uuid = ?
                """,
                (ts, revert_actor, audit_uuid),
            )
            if row is not None:
                conn.execute(
                    """
                    INSERT INTO response_audit_log (
                        audit_uuid, session_id, timestamp, target_ip, action,
                        actor, dry_run, status, rule_name, details_json
                    ) VALUES (?, ?, ?, ?, 'unblock', ?, ?, 'reverted', ?, '{}')
                    """,
                    (
                        audit_uuid,
                        row["session_id"],
                        ts,
                        row["target_ip"],
                        revert_actor,
                        row["dry_run"],
                        row["rule_name"],
                    ),
                )

    def get_timeline(
        self,
        session_id: str | None = None,
        start_ts: datetime | str | None = None,
        end_ts: datetime | str | None = None,
        src_ip: str | None = None,
        limit: int | None = 500,
    ) -> list[dict[str, Any]]:
        """Query chronological timeline across alerts, correlations, honeypot, and responses."""
        clauses: list[str] = []
        params: list[Any] = []
        if session_id:
            clauses.append("session_id = ?")
            params.append(session_id)
        if start_ts is not None:
            clauses.append("timestamp >= ?")
            params.append(start_ts if isinstance(start_ts, str) else format_utc_iso(start_ts))
        if end_ts is not None:
            clauses.append("timestamp <= ?")
            params.append(end_ts if isinstance(end_ts, str) else format_utc_iso(end_ts))
        if src_ip:
            clauses.append("src_ip = ?")
            params.append(src_ip)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        limit_sql = "LIMIT ?" if limit is not None else ""
        sql = f"""
            SELECT timestamp, session_id, event_category, severity, src_ip, title,
                   mitre_tactic_id, mitre_tactic_name, mitre_technique_id,
                   mitre_technique_name, record_id
            FROM unified_timeline
            {where_sql}
            ORDER BY timestamp ASC
            {limit_sql}
        """
        if limit is not None:
            params.append(limit)
        with self._connect(write=False) as conn:
            rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def get_active_blocks(self, session_id: str | None = None) -> list[dict[str, Any]]:
        """Return executed quarantine rules that have not yet been reverted."""
        return self.get_unreverted_quarantines(session_id=session_id, include_dry_run=False)

    def get_unreverted_quarantines(
        self,
        session_id: str | None = None,
        include_dry_run: bool = False,
    ) -> list[dict[str, Any]]:
        """Return all un-reverted quarantine rows without arbitrary row-count caps."""
        statuses = "('executed', 'dry_run')" if include_dry_run else "('executed')"
        sql = f"""
            SELECT * FROM responses_taken
            WHERE status IN {statuses} AND action = 'quarantine'
        """
        params: list[Any] = []
        if session_id:
            sql += " AND session_id = ?"
            params.append(session_id)
        sql += " ORDER BY timestamp ASC"
        with self._connect(write=False) as conn:
            rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def get_attack_breakdown(
        self,
        session_id: str | None = None,
        src_ip: str | None = None,
        severities: tuple[str, ...] | list[str] | None = None,
    ) -> list[dict[str, Any]]:
        """Aggregate MITRE ATT&CK counts filtered optionally by session, src_ip, and severity."""
        clauses: list[str] = []
        params: list[Any] = []
        if session_id:
            clauses.append("session_id = ?")
            params.append(session_id)
        if src_ip:
            clauses.append("src_ip = ?")
            params.append(src_ip)
        if severities:
            placeholders = ",".join("?" for _ in severities)
            clauses.append(f"severity IN ({placeholders})")
            params.extend(str(s).upper() for s in severities)

        where_clause = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"""
            SELECT mitre_tactic_id, mitre_tactic_name, mitre_technique_id,
                   mitre_technique_name, COUNT(*) AS hit_count
            FROM (
                SELECT session_id, src_ip, severity, mitre_tactic_id, mitre_tactic_name,
                       mitre_technique_id, mitre_technique_name FROM raw_alerts
                UNION ALL
                SELECT session_id, src_ip, severity, mitre_tactic_id, mitre_tactic_name,
                       mitre_technique_id, mitre_technique_name FROM correlated_alerts
                UNION ALL
                SELECT session_id, src_ip, 'HIGH' AS severity, mitre_tactic_id, mitre_tactic_name,
                       mitre_technique_id, mitre_technique_name FROM honeypot_hits
            )
            {where_clause}
            GROUP BY mitre_tactic_id, mitre_tactic_name, mitre_technique_id, mitre_technique_name
            ORDER BY hit_count DESC
        """
        with self._connect(write=False) as conn:
            rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def list_sessions(self) -> list[dict[str, Any]]:
        """Return all scan sessions ordered newest first."""
        with self._connect(write=False) as conn:
            rows = conn.execute("SELECT * FROM scan_sessions ORDER BY started_at DESC").fetchall()
        return [dict(r) for r in rows]

    def _query_table_desc(
        self, table_name: str, session_id: str | None = None, limit: int | None = 200
    ) -> list[dict[str, Any]]:
        where_clause = "WHERE session_id = ?" if session_id else ""
        params: list[Any] = [session_id] if session_id else []
        limit_sql = "LIMIT ?" if limit is not None else ""
        if limit is not None:
            params.append(limit)
        sql = f"SELECT * FROM {table_name} {where_clause} ORDER BY timestamp DESC {limit_sql}"
        with self._connect(write=False) as conn:
            return [dict(r) for r in conn.execute(sql, params).fetchall()]

    def get_recent_raw_alerts(
        self, session_id: str | None = None, limit: int | None = 200
    ) -> list[dict[str, Any]]:
        """Return recent raw alerts newest first."""
        return self._query_table_desc("raw_alerts", session_id=session_id, limit=limit)

    def get_correlated_alerts(
        self, session_id: str | None = None, limit: int | None = 200
    ) -> list[dict[str, Any]]:
        """Return correlated alerts newest first."""
        return self._query_table_desc("correlated_alerts", session_id=session_id, limit=limit)

    def get_honeypot_hits(
        self, session_id: str | None = None, limit: int | None = 200
    ) -> list[dict[str, Any]]:
        """Return honeypot hits newest first."""
        return self._query_table_desc("honeypot_hits", session_id=session_id, limit=limit)

    def get_responses(
        self, session_id: str | None = None, limit: int | None = 200
    ) -> list[dict[str, Any]]:
        """Return response records newest first."""
        return self._query_table_desc("responses_taken", session_id=session_id, limit=limit)


class _NullContext:
    def __enter__(self) -> None:
        return None

    def __exit__(self, *args: Any) -> None:
        return None
