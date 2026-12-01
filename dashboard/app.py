"""SentinelIDS Enterprise SOC Dashboard (Streamlit): Posture, ATT&CK & Forensics."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
from typing import Any

import pandas as pd
import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.config import SentinelSettings, load_settings  # noqa: E402
from core.models import Severity, format_utc_iso, parse_utc_timestamp  # noqa: E402
from dashboard.charts import (  # noqa: E402
    build_attack_matrix_heatmap,
    build_attack_tactic_bar,
    build_severity_donut,
    build_timeline_figure,
    build_top_sources_bar,
)
from dashboard.queries import (  # noqa: E402
    load_attack_breakdown_df,
    load_correlated_alerts_df,
    load_honeypot_hits_df,
    load_ml_metrics,
    load_raw_alerts_df,
    load_responses_df,
    load_sessions_df,
    load_timeline_df,
)
from dashboard.theme import (  # noqa: E402
    inject_soc_theme,
    render_command_header,
    render_escalation_card,
    render_kpi_strip,
)
from response.audit import AuditLogger  # noqa: E402

_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _highest_severity(raw_df: pd.DataFrame, corr_df: pd.DataFrame) -> str:
    levels: list[Severity] = []
    for df in (raw_df, corr_df):
        if not df.empty and "severity" in df.columns:
            for item in df["severity"].dropna().tolist():
                try:
                    levels.append(Severity[str(item).upper()])
                except KeyError:
                    continue
    return max(levels, key=lambda s: s.rank).value if levels else "LOW"


def _sanitize_csv_cell(value: Any) -> Any:
    """Neutralize spreadsheet formula-injection prefixes on string CSV cells."""
    if not isinstance(value, str):
        return value
    if value.startswith(_CSV_FORMULA_PREFIXES) or value.lstrip().startswith(_CSV_FORMULA_PREFIXES):
        return "'" + value
    return value


def _df_to_safe_csv_bytes(df: pd.DataFrame) -> bytes:
    """Serialize DataFrame to UTF-8 CSV with Excel formula-injection protection."""
    safe_df = df.copy()
    for col in safe_df.columns:
        if (
            pd.api.types.is_string_dtype(safe_df[col])
            or pd.api.types.is_object_dtype(safe_df[col])
        ):
            safe_df[col] = safe_df[col].map(_sanitize_csv_cell)
    return safe_df.to_csv(index=False).encode("utf-8")


def _parse_optional_utc(text: str, field_label: str) -> tuple[str | None, str | None]:
    """Parse optional ISO-8601 timestamp text into canonical UTC ISO string."""
    stripped = text.strip()
    if not stripped:
        return None, None
    try:
        parsed = parse_utc_timestamp(stripped)
        return format_utc_iso(parsed), None
    except (TypeError, ValueError):
        return None, f"Invalid {field_label} timestamp ({stripped!r}); expected ISO-8601 UTC."


def _filter_df(
    df: pd.DataFrame,
    ip_filter: str | None,
    severity_filter: list[str],
    ip_col: str = "src_ip",
    sev_col: str | None = "severity",
) -> pd.DataFrame:
    if df.empty:
        return df
    out = df
    if ip_filter and ip_col in out.columns:
        out = out[out[ip_col] == ip_filter]
    if severity_filter and sev_col and sev_col in out.columns:
        out = out[out[sev_col].isin(severity_filter)]
    return out


def _filter_audit_entries(
    entries: list[dict[str, Any]],
    session_id: str | None,
    ip_filter: str | None,
    severity_filter: list[str],
) -> list[dict[str, Any]]:
    filtered: list[dict[str, Any]] = []
    for entry in entries:
        if session_id and entry.get("session_id") != session_id:
            continue
        if ip_filter and entry.get("target_ip") != ip_filter:
            continue
        if severity_filter and entry.get("tier") and entry.get("tier") not in severity_filter:
            continue
        filtered.append(entry)
    return filtered


def _render_sidebar(settings: SentinelSettings) -> None:
    with st.sidebar:
        st.markdown(
            """
            <div class="sidebar-brand">
                <div class="sidebar-brand-title">SENTINELIDS</div>
                <div class="sidebar-brand-sub">Lab Intrusion &amp; Forensics Console</div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.markdown(
            '<div class="sidebar-section-label">Response Guard</div>', unsafe_allow_html=True
        )
        if settings.response.dry_run:
            st.markdown(
                """
                <div class="posture-box">
                    <span class="posture-dot" style="background:#10b981;"></span>
                    <strong style="color:#34d399;">Dry-Run Mode Enabled</strong><br/>
                    <span style="color:#94a3b8;">
                        Firewall blocks simulated &amp; audited safely.
                    </span>
                </div>
                """,
                unsafe_allow_html=True,
            )
        else:
            st.markdown(
                """
                <div class="posture-box">
                    <span class="posture-dot" style="background:#ef4444;"></span>
                    <strong style="color:#f87171;">Active Firewall Armed</strong><br/>
                    <span style="color:#94a3b8;">
                        High-severity non-allowlisted IPs quarantined.
                    </span>
                </div>
                """,
                unsafe_allow_html=True,
            )
        st.caption("Kill Switch: `scripts\\revert_all.ps1 -LiveSweep`")

        ml_metrics = load_ml_metrics(settings.ml_anomaly.metrics_path)
        st.markdown(
            '<div class="sidebar-section-label">ML Heuristic Layer</div>', unsafe_allow_html=True
        )
        if ml_metrics:
            fpr_pct = ml_metrics.get("measured_false_positive_rate", 0.0) * 100.0
            win_cnt = ml_metrics.get("total_windows", 0)
            st.markdown(
                f"""
                <div class="posture-box">
                    <strong>Isolation Forest Trained</strong><br/>
                    <span style="color:#38bdf8;">Holdout FPR: {fpr_pct:.2f}%</span>
                    <span style="color:#64748b;">({win_cnt} windows)</span>
                </div>
                """,
                unsafe_allow_html=True,
            )
        else:
            st.markdown(
                """
                <div class="posture-box">
                    <span class="posture-dot" style="background:#64748b;"></span>
                    <span style="color:#94a3b8;">Baseline model not trained yet</span><br/>
                    <code style="font-size:0.7rem;">sentinel.py train-ml --eve logs\\eve.json</code>
                </div>
                """,
                unsafe_allow_html=True,
            )

        st.markdown(
            '<div class="sidebar-section-label">Sensor Pipeline</div>', unsafe_allow_html=True
        )
        st.markdown(
            """
            <div class="posture-box">
                <span class="posture-dot" style="background:#38bdf8;"></span>
                <strong>Multi-Layer Stack</strong><br/>
                <span style="color:#94a3b8;">
                    Suricata EVE &bull; 5 Correlation Rules<br/>
                    Decoy SSH 2222 / HTTP 8088 &bull; SQLite WAL
                </span>
            </div>
            """,
            unsafe_allow_html=True,
        )


def _render_filter_bar(
    sessions_df: pd.DataFrame,
) -> tuple[str | None, str | None, list[str], bool]:
    session_options = ["All Sessions"]
    if not sessions_df.empty:
        for _, row in sessions_df.iterrows():
            session_options.append(f"{row['session_id']} [{row['mode']}]")

    with st.container(border=True):
        col_sess, col_ip, col_sev, col_auto, col_btn = st.columns(
            [2.1, 1.8, 1.7, 1.05, 0.85], vertical_alignment="bottom"
        )
        with col_sess:
            selected_label = st.selectbox("Session Scope", session_options)
        with col_ip:
            ip_filter = (
                st.text_input("Filter Source IP", placeholder="e.g. 192.168.56.101").strip()
                or None
            )
        with col_sev:
            severity_filter = st.multiselect(
                "Severity Filter",
                options=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
                default=[],
                placeholder="All Severities",
            )
        with col_auto:
            auto_refresh = st.toggle("Auto-Refresh", value=False)
        with col_btn:
            if st.button("Refresh", width="stretch"):
                st.rerun()

    selected_session = (
        None if selected_label == "All Sessions" else selected_label.split(" [", maxsplit=1)[0]
    )
    return selected_session, ip_filter, severity_filter, auto_refresh


def _render_overview_tab(
    raw_df: pd.DataFrame, corr_df: pd.DataFrame, attack_df: pd.DataFrame
) -> None:
    col_left, col_right = st.columns([1, 1.35])
    with col_left:
        with st.container(border=True):
            st.plotly_chart(
                build_severity_donut(raw_df, corr_df),
                width="stretch",
                key="overview_sev_donut",
            )
    with col_right:
        with st.container(border=True):
            st.plotly_chart(
                build_top_sources_bar(raw_df, corr_df),
                width="stretch",
                key="overview_top_sources",
            )

    with st.container(border=True):
        st.plotly_chart(
            build_attack_tactic_bar(attack_df),
            width="stretch",
            key="overview_tactic_bar",
        )

    if not corr_df.empty:
        st.markdown("#### Latest Correlated Incidents")
        for _, row in corr_df.head(3).iterrows():
            render_escalation_card(row.to_dict())


def _render_live_tab(raw_df: pd.DataFrame) -> None:
    with st.container(border=True):
        st.subheader("Raw Suricata Signatures & ML Outlier Feed")
        if raw_df.empty:
            st.info("No alerts recorded for the selected session/filter.")
            return
        cols = [
            "timestamp",
            "source",
            "severity",
            "src_ip",
            "dest_ip",
            "dest_port",
            "proto",
            "signature",
            "mitre_tactic_name",
            "mitre_technique_id",
        ]
        view_df = raw_df[[c for c in cols if c in raw_df.columns]]
        st.dataframe(view_df.head(500), width="stretch", height=420)
        st.download_button(
            "Export Filtered Alerts (CSV)",
            data=_df_to_safe_csv_bytes(view_df),
            file_name="sentinel_alerts.csv",
            mime="text/csv",
        )


def _render_mitre_tab(attack_df: pd.DataFrame) -> None:
    col_a, col_b = st.columns([1, 1.2])
    with col_a:
        with st.container(border=True):
            st.plotly_chart(
                build_attack_tactic_bar(attack_df),
                width="stretch",
                key="mitre_tactic_bar",
            )
    with col_b:
        with st.container(border=True):
            st.plotly_chart(
                build_attack_matrix_heatmap(attack_df),
                width="stretch",
                key="mitre_heatmap",
            )
    if not attack_df.empty:
        with st.container(border=True):
            st.dataframe(attack_df, width="stretch")


def _render_correlations_tab(corr_df: pd.DataFrame) -> None:
    st.subheader("Multi-Stage Correlation Escalations")
    if corr_df.empty:
        st.info("No multi-stage correlation escalations recorded yet.")
        return
    for _, row in corr_df.iterrows():
        render_escalation_card(row.to_dict())


def _render_honeypot_tab(hp_df: pd.DataFrame) -> None:
    with st.container(border=True):
        st.subheader("Local Defensive Honeypot Interactions")
        if hp_df.empty:
            st.info("No honeypot probes logged yet.")
            return
        hp_cols = [
            "timestamp",
            "service",
            "src_ip",
            "src_port",
            "dest_port",
            "bytes_received",
            "payload_preview",
            "mitre_technique_id",
        ]
        st.dataframe(
            hp_df[[c for c in hp_cols if c in hp_df.columns]].head(500),
            width="stretch",
            height=360,
        )


def _render_response_tab(
    settings: SentinelSettings,
    resp_df: pd.DataFrame,
    selected_session: str | None,
    ip_filter: str | None,
    severity_filter: list[str],
) -> None:
    with st.container(border=True):
        st.subheader("Automated / Dry-Run Responses & Immutable Audit Trail")
        if resp_df.empty:
            st.info("No automated or dry-run responses triggered yet.")
        else:
            st.dataframe(resp_df.head(500), width="stretch")

        audit_entries = _filter_audit_entries(
            AuditLogger(settings.response.audit_log_path).read_all_entries(),
            session_id=selected_session,
            ip_filter=ip_filter,
            severity_filter=severity_filter,
        )
        if audit_entries:
            st.markdown("#### Append-Only JSONL Audit Trail (Latest 100)")
            st.dataframe(pd.DataFrame(audit_entries[-100:][::-1]), width="stretch")


def _render_timeline_tab(
    settings: SentinelSettings,
    selected_session: str | None,
    ip_filter: str | None,
) -> None:
    with st.container(border=True):
        st.subheader("Chronological Forensic Timeline Reconstruction")
        now_utc = datetime.now(timezone.utc)
        default_start = now_utc - timedelta(hours=settings.dashboard.default_timeline_hours)
        t_col1, t_col2 = st.columns(2)
        with t_col1:
            start_str = st.text_input(
                "Start UTC (ISO-8601)", value=default_start.strftime("%Y-%m-%dT%H:%M:%SZ")
            )
        with t_col2:
            end_str = st.text_input("End UTC (ISO-8601, blank = open)", value="")

        start_iso, start_err = _parse_optional_utc(start_str, "Start UTC")
        end_iso, end_err = _parse_optional_utc(end_str, "End UTC")
        if start_err:
            st.warning(start_err)
        if end_err:
            st.warning(end_err)

        timeline_df = load_timeline_df(
            settings.storage.db_path,
            session_id=selected_session,
            start_ts=start_iso if selected_session is None else None,
            end_ts=end_iso,
            src_ip=ip_filter,
        )
        st.plotly_chart(
            build_timeline_figure(timeline_df),
            width="stretch",
            key="timeline_swimlane",
        )
        if not timeline_df.empty:
            st.dataframe(timeline_df, width="stretch")


def _render_telemetry_body(
    settings: SentinelSettings,
    selected_session: str | None,
    ip_filter: str | None,
    severity_filter: list[str],
    header_slot: Any,
) -> None:
    db_path = settings.storage.db_path
    raw_df = _filter_df(
        load_raw_alerts_df(db_path, session_id=selected_session),
        ip_filter,
        severity_filter,
    )
    corr_df = _filter_df(
        load_correlated_alerts_df(db_path, session_id=selected_session),
        ip_filter,
        severity_filter,
    )
    hp_sevs = ["HIGH"] if ("HIGH" in severity_filter or not severity_filter) else []
    hp_df = (
        _filter_df(
            load_honeypot_hits_df(db_path, session_id=selected_session),
            ip_filter,
            [],
            sev_col=None,
        )
        if hp_sevs
        else pd.DataFrame()
    )
    resp_df = _filter_df(
        load_responses_df(db_path, session_id=selected_session),
        ip_filter,
        severity_filter,
        ip_col="target_ip",
        sev_col="tier",
    )
    attack_df = load_attack_breakdown_df(
        db_path,
        session_id=selected_session,
        src_ip=ip_filter,
        severities=severity_filter or None,
    )

    distinct_techs = int(attack_df["mitre_technique_id"].nunique()) if not attack_df.empty else 0
    total_events = len(raw_df) + len(corr_df) + len(hp_df)
    peak_sev = _highest_severity(raw_df, corr_df)

    with header_slot.container():
        render_command_header(
            session_label=selected_session or "ALL SESSIONS",
            dry_run=settings.response.dry_run,
            total_events=total_events,
            highest_severity=peak_sev,
        )

    render_kpi_strip(
        [
            {
                "label": "Raw & ML Alerts",
                "value": len(raw_df),
                "foot": "Suricata rules + outliers",
                "accent": "#38bdf8",
            },
            {
                "label": "Escalations",
                "value": len(corr_df),
                "foot": "Correlated attack chains",
                "accent": "#ef4444",
            },
            {
                "label": "Honeypot Hits",
                "value": len(hp_df),
                "foot": "Decoy SSH 2222 / HTTP 8088",
                "accent": "#f97316",
            },
            {
                "label": "Responses",
                "value": len(resp_df),
                "foot": "Audited containment actions",
                "accent": "#10b981",
            },
            {
                "label": "ATT&CK Coverage",
                "value": distinct_techs,
                "foot": "Unique techniques matched",
                "accent": "#eab308",
            },
        ]
    )

    tabs = st.tabs(
        [
            "Command Overview",
            "Live Alert Feed",
            "MITRE ATT&CK Matrix",
            "Correlations",
            "Honeypot Traps",
            "Response & Audit",
            "Forensic Timeline",
        ]
    )
    with tabs[0]:
        _render_overview_tab(raw_df, corr_df, attack_df)
    with tabs[1]:
        _render_live_tab(raw_df)
    with tabs[2]:
        _render_mitre_tab(attack_df)
    with tabs[3]:
        _render_correlations_tab(corr_df)
    with tabs[4]:
        _render_honeypot_tab(hp_df)
    with tabs[5]:
        _render_response_tab(settings, resp_df, selected_session, ip_filter, severity_filter)
    with tabs[6]:
        _render_timeline_tab(settings, selected_session, ip_filter)


def main() -> None:
    st.set_page_config(
        page_title="SentinelIDS // SOC Console",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    inject_soc_theme()

    settings = load_settings(root_dir=PROJECT_ROOT)
    sessions_df = load_sessions_df(settings.storage.db_path)

    _render_sidebar(settings)
    header_slot = st.empty()
    selected_session, ip_filter, severity_filter, auto_refresh = _render_filter_bar(sessions_df)

    if auto_refresh and hasattr(st, "fragment"):
        interval = timedelta(seconds=settings.dashboard.refresh_interval_seconds)

        @st.fragment(run_every=interval)
        def _live_telemetry_fragment() -> None:
            _render_telemetry_body(
                settings, selected_session, ip_filter, severity_filter, header_slot
            )

        _live_telemetry_fragment()
    else:
        _render_telemetry_body(settings, selected_session, ip_filter, severity_filter, header_slot)


if __name__ == "__main__":
    main()
