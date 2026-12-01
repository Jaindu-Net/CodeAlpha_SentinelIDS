"""Read-only SQLite + Pandas query helpers for the SentinelIDS dashboard."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd

from storage.repository import ForensicRepository


def _repo_or_none(db_path: Path | str) -> ForensicRepository | None:
    path = Path(db_path)
    if not path.exists():
        return None
    return ForensicRepository(path, initialize=False)


def load_sessions_df(db_path: Path | str) -> pd.DataFrame:
    repo = _repo_or_none(db_path)
    if repo is None:
        return pd.DataFrame(
            columns=["session_id", "started_at", "ended_at", "mode", "interface_or_pcap", "dry_run"]
        )
    rows = repo.list_sessions()
    return pd.DataFrame(rows) if rows else pd.DataFrame(
        columns=["session_id", "started_at", "ended_at", "mode", "interface_or_pcap", "dry_run"]
    )


def load_raw_alerts_df(
    db_path: Path | str, session_id: str | None = None, limit: int | None = None
) -> pd.DataFrame:
    repo = _repo_or_none(db_path)
    if repo is None:
        return pd.DataFrame()
    rows = repo.get_recent_raw_alerts(session_id=session_id, limit=limit)
    return pd.DataFrame(rows)


def load_correlated_alerts_df(
    db_path: Path | str, session_id: str | None = None, limit: int | None = None
) -> pd.DataFrame:
    repo = _repo_or_none(db_path)
    if repo is None:
        return pd.DataFrame()
    rows = repo.get_correlated_alerts(session_id=session_id, limit=limit)
    return pd.DataFrame(rows)


def load_honeypot_hits_df(
    db_path: Path | str, session_id: str | None = None, limit: int | None = None
) -> pd.DataFrame:
    repo = _repo_or_none(db_path)
    if repo is None:
        return pd.DataFrame()
    rows = repo.get_honeypot_hits(session_id=session_id, limit=limit)
    return pd.DataFrame(rows)


def load_responses_df(
    db_path: Path | str, session_id: str | None = None, limit: int | None = None
) -> pd.DataFrame:
    repo = _repo_or_none(db_path)
    if repo is None:
        return pd.DataFrame()
    rows = repo.get_responses(session_id=session_id, limit=limit)
    return pd.DataFrame(rows)


def load_attack_breakdown_df(
    db_path: Path | str,
    session_id: str | None = None,
    src_ip: str | None = None,
    severities: tuple[str, ...] | list[str] | None = None,
) -> pd.DataFrame:
    repo = _repo_or_none(db_path)
    if repo is None:
        return pd.DataFrame()
    rows = repo.get_attack_breakdown(
        session_id=session_id, src_ip=src_ip, severities=severities
    )
    return pd.DataFrame(rows)


def load_timeline_df(
    db_path: Path | str,
    session_id: str | None = None,
    start_ts: str | None = None,
    end_ts: str | None = None,
    src_ip: str | None = None,
    limit: int | None = 1000,
) -> pd.DataFrame:
    repo = _repo_or_none(db_path)
    if repo is None:
        return pd.DataFrame()
    rows = repo.get_timeline(
        session_id=session_id,
        start_ts=start_ts,
        end_ts=end_ts,
        src_ip=src_ip,
        limit=limit,
    )
    return pd.DataFrame(rows)


def load_ml_metrics(metrics_path: Path | str) -> dict[str, Any] | None:
    path = Path(metrics_path)
    if not path.exists():
        return None
    try:
        return dict(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError):
        return None
