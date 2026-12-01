"""Kill-switch script reverting all automated SentinelIDS firewall blocks via audit logs."""

from __future__ import annotations

import argparse

from core.config import load_allowlist, load_settings
from core.logging_utils import get_logger
from response.allowlist import AllowlistGuard
from response.audit import AuditLogger
from response.firewall import WindowsFirewallManager
from storage.repository import ForensicRepository

logger = get_logger("sentinel.response.revert_all")


def revert_session_responses(
    repository: ForensicRepository,
    audit_logger: AuditLogger,
    firewall: WindowsFirewallManager,
    session_id: str | None = None,
    include_dry_run_records: bool = False,
) -> list[str]:
    """Revert every un-reverted quarantine rule recorded in SQLite / audit log."""
    candidates = repository.get_unreverted_quarantines(
        session_id=session_id, include_dry_run=include_dry_run_records
    )

    reverted_uuids: list[str] = []
    for row in candidates:
        rule_names = tuple(
            r.strip() for r in str(row.get("rule_name", "")).split(",") if r.strip()
        )
        ok, msg = firewall.unblock_rule_names(rule_names)
        if not ok:
            logger.error("Failed to remove firewall rules %s: %s", rule_names, msg)
            continue

        audit_logger.record_reversion(
            audit_uuid=str(row["audit_uuid"]),
            session_id=str(row["session_id"]),
            target_ip=str(row["target_ip"]),
            rule_name=str(row.get("rule_name", "")),
            revert_actor="manual_kill_switch",
            dry_run=bool(row.get("dry_run", 1)),
            details={"message": msg},
        )
        reverted_uuids.append(str(row["audit_uuid"]))

    return reverted_uuids


def main() -> None:
    parser = argparse.ArgumentParser(description="SentinelIDS Emergency Kill Switch")
    parser.add_argument("--settings", default="config/settings.yaml", help="Path to settings.yaml")
    parser.add_argument("--session-id", default=None, help="Specific session ID to revert")
    parser.add_argument(
        "--all-sessions", action="store_true", help="Revert blocks across all sessions"
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Actually invoke Remove-NetFirewallRule (otherwise respects settings.dry_run)",
    )
    args = parser.parse_args()

    settings = load_settings(args.settings)
    repo = ForensicRepository(settings.storage.db_path, settings.storage.busy_timeout_ms)
    audit_logger = AuditLogger(settings.response.audit_log_path, repository=repo)
    allowlist = AllowlistGuard(load_allowlist(settings.response.allowlist_path))
    dry_run = settings.response.dry_run and not args.live
    firewall = WindowsFirewallManager(
        allowlist=allowlist,
        rule_group=settings.response.firewall_rule_group,
        dry_run=dry_run,
    )

    target_session = None if args.all_sessions else args.session_id
    if target_session is None and not args.all_sessions:
        sessions = repo.list_sessions()
        if not sessions:
            remaining = firewall.list_active_group_rules()
            group_name = settings.response.firewall_rule_group
            print(
                "[SentinelIDS Kill Switch] No sessions stored; "
                f"remaining '{group_name}' firewall rules: {len(remaining)}"
            )
            return
        target_session = sessions[0]["session_id"]

    reverted = revert_session_responses(
        repository=repo,
        audit_logger=audit_logger,
        firewall=firewall,
        session_id=target_session,
        include_dry_run_records=True,
    )
    remaining = firewall.list_active_group_rules()
    print(
        f"[SentinelIDS Kill Switch] Reverted {len(reverted)} recorded action(s). "
        f"Remaining '{settings.response.firewall_rule_group}' firewall rules: {len(remaining)}"
    )


if __name__ == "__main__":
    main()
