"""Enterprise SOC visual theme, layout CSS, and XSS-safe HTML component renderers."""

from __future__ import annotations

import html
from typing import Any

import streamlit as st

_SEVERITY_STYLES: dict[str, tuple[str, str]] = {
    "CRITICAL": ("#ef4444", "rgba(239, 68, 68, 0.14)"),
    "HIGH": ("#f97316", "rgba(249, 115, 22, 0.14)"),
    "MEDIUM": ("#eab308", "rgba(234, 179, 8, 0.14)"),
    "LOW": ("#38bdf8", "rgba(56, 189, 248, 0.14)"),
    "INFO": ("#94a3b8", "rgba(148, 163, 184, 0.12)"),
}


def inject_soc_theme() -> None:
    """Inject clean obsidian enterprise SOC CSS tokens and component refinements."""
    font_url = (
        "https://fonts.googleapis.com/css2?"
        "family=JetBrains+Mono:wght@400;500;600;700&"
        "family=Plus+Jakarta+Sans:wght@400;500;600;700&display=swap"
    )
    css = """
        <style>
        @import url('__FONT_URL__');

        :root {
            --bg-canvas: #090d16;
            --bg-surface: #111827;
            --bg-elevated: #161f31;
            --border-subtle: rgba(148, 163, 184, 0.14);
            --border-focus: rgba(56, 189, 248, 0.42);
            --text-primary: #f1f5f9;
            --text-secondary: #94a3b8;
            --text-muted: #64748b;
            --accent-cyan: #38bdf8;
            --accent-amber: #f97316;
            --accent-crimson: #ef4444;
            --accent-emerald: #10b981;
            --font-sans: 'Plus Jakarta Sans', 'Segoe UI', system-ui, sans-serif;
            --font-mono: 'JetBrains Mono', Consolas, monospace;
        }

        /* Hide deploy/menu chrome while keeping sidebar expand toggle accessible */
        [data-testid="stAppDeployButton"],
        [data-testid="stMainMenu"],
        [data-testid="stToolbarActions"],
        [data-testid="stDecoration"] {
            display: none !important;
        }
        header[data-testid="stHeader"] {
            background: transparent;
            height: auto;
            min-height: 2.2rem;
            pointer-events: none;
        }
        [data-testid="stExpandSidebarButton"] {
            pointer-events: auto;
            visibility: visible !important;
            color: var(--text-primary) !important;
            background-color: var(--bg-surface) !important;
            border: 1px solid rgba(56, 189, 248, 0.38) !important;
            border-radius: 8px !important;
            margin-top: 0.2rem;
        }
        [data-testid="stExpandSidebarButton"]:hover {
            border-color: var(--accent-cyan) !important;
            background-color: var(--bg-elevated) !important;
        }

        .stApp {
            background:
                radial-gradient(ellipse 80% 45% at 50% -10%, rgba(56, 189, 248, 0.08), transparent),
                var(--bg-canvas);
            font-family: var(--font-sans);
            color: var(--text-primary);
        }

        .block-container {
            padding-top: 1rem;
            padding-bottom: 2.5rem;
            padding-left: 2rem;
            padding-right: 2rem;
            max-width: 1460px;
        }

        /* Sidebar refinement */
        section[data-testid="stSidebar"] {
            background-color: #0b101b;
            border-right: 1px solid var(--border-subtle);
        }
        [data-testid="stSidebarContent"] {
            padding-top: 2rem !important;
        }
        [data-testid="stSidebarHeader"] {
            height: 0 !important;
            min-height: 0 !important;
            padding: 0 !important;
            margin: 0 !important;
            overflow: visible !important;
            justify-content: flex-end !important;
        }
        [data-testid="stLogoSpacer"] {
            display: none !important;
        }
        [data-testid="stSidebarUserContent"] {
            padding-top: 0 !important;
        }
        [data-testid="stSidebarCollapseButton"] {
            position: relative;
            top: 0.45rem;
            margin-left: auto;
            z-index: 20;
        }
        .sidebar-brand {
            padding: 0.78rem 2.25rem 0.78rem 0.9rem;
            margin-bottom: 0.95rem;
            background: var(--bg-surface);
            border: 1px solid var(--border-subtle);
            border-radius: 10px;
        }
        .sidebar-brand-title {
            font-family: var(--font-mono);
            font-size: 0.95rem;
            font-weight: 700;
            letter-spacing: 0.1em;
            color: #f8fafc;
        }
        .sidebar-brand-sub {
            font-size: 0.74rem;
            color: var(--text-muted);
            margin-top: 0.15rem;
        }
        .sidebar-section-label {
            font-family: var(--font-mono);
            font-size: 0.68rem;
            font-weight: 600;
            letter-spacing: 0.1em;
            text-transform: uppercase;
            color: var(--text-muted);
            margin: 0.9rem 0 0.4rem 0;
        }
        .posture-box {
            border-radius: 8px;
            padding: 0.65rem 0.8rem;
            border: 1px solid var(--border-subtle);
            background: var(--bg-surface);
            font-size: 0.78rem;
            line-height: 1.4;
        }
        .posture-dot {
            display: inline-block;
            width: 7px;
            height: 7px;
            border-radius: 999px;
            margin-right: 6px;
            vertical-align: middle;
        }

        h1, h2, h3, h4 {
            font-family: var(--font-sans) !important;
            letter-spacing: -0.02em;
            color: var(--text-primary);
        }
        code, pre {
            font-family: var(--font-mono) !important;
        }

        /* Native bordered containers styled as sleek SOC panels */
        [data-testid="stVerticalBlockBorderWrapper"] {
            background-color: var(--bg-surface);
            border: 1px solid var(--border-subtle) !important;
            border-radius: 10px !important;
            padding: 0.75rem 0.9rem 0.5rem 0.9rem !important;
        }

        /* Sleek Top Header Bar */
        .soc-header {
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: center;
            gap: 1rem;
            padding: 0.95rem 1.25rem;
            margin-bottom: 1rem;
            background: var(--bg-surface);
            border: 1px solid var(--border-subtle);
            border-radius: 10px;
        }
        .soc-header-left {
            display: flex;
            flex-direction: column;
            gap: 0.2rem;
        }
        .soc-kicker {
            font-family: var(--font-mono);
            font-size: 0.68rem;
            font-weight: 600;
            letter-spacing: 0.12em;
            text-transform: uppercase;
            color: var(--accent-cyan);
            display: flex;
            align-items: center;
            gap: 0.45rem;
        }
        .soc-live-dot {
            width: 7px;
            height: 7px;
            border-radius: 999px;
            background: var(--accent-emerald);
            box-shadow: 0 0 8px rgba(16, 185, 129, 0.7);
            display: inline-block;
        }
        .soc-title {
            font-size: 1.38rem;
            font-weight: 700;
            color: #f8fafc;
            line-height: 1.2;
        }
        .soc-meta-line {
            font-size: 0.8rem;
            color: var(--text-secondary);
        }
        .soc-header-right {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            gap: 0.5rem;
        }
        .status-chip {
            font-family: var(--font-mono);
            font-size: 0.72rem;
            font-weight: 600;
            padding: 0.34rem 0.7rem;
            border-radius: 6px;
            background: var(--bg-elevated);
            border: 1px solid var(--border-subtle);
            color: #cbd5e1;
            white-space: nowrap;
        }
        .chip-safe {
            border-color: rgba(16, 185, 129, 0.35);
            background: rgba(16, 185, 129, 0.1);
            color: #34d399;
        }
        .chip-armed {
            border-color: rgba(239, 68, 68, 0.45);
            background: rgba(239, 68, 68, 0.12);
            color: #f87171;
        }
        .chip-warn {
            border-color: rgba(249, 115, 22, 0.4);
            background: rgba(249, 115, 22, 0.12);
            color: #fb923c;
        }

        /* Uniform Aligned KPI Strip */
        .kpi-row {
            display: grid;
            grid-template-columns: repeat(5, minmax(0, 1fr));
            gap: 0.85rem;
            margin-bottom: 1.1rem;
        }
        @media (max-width: 1100px) {
            .kpi-row { grid-template-columns: repeat(2, minmax(0, 1fr)); }
        }
        .kpi-tile {
            background: var(--bg-surface);
            border: 1px solid var(--border-subtle);
            border-radius: 10px;
            padding: 0.9rem 1.05rem;
            display: flex;
            flex-direction: column;
            justify-content: space-between;
            min-height: 104px;
            transition: border-color 0.18s ease;
        }
        .kpi-tile:hover {
            border-color: var(--border-focus);
        }
        .kpi-head {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 0.4rem;
        }
        .kpi-label {
            font-family: var(--font-mono);
            font-size: 0.69rem;
            font-weight: 600;
            letter-spacing: 0.08em;
            text-transform: uppercase;
            color: var(--text-secondary);
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }
        .kpi-dot {
            width: 7px;
            height: 7px;
            border-radius: 999px;
            background: var(--dot-color, var(--accent-cyan));
            flex-shrink: 0;
        }
        .kpi-num {
            font-family: var(--font-mono);
            font-variant-numeric: tabular-nums;
            font-size: 1.8rem;
            font-weight: 700;
            color: #f8fafc;
            line-height: 1.15;
            margin: 0.35rem 0 0.2rem 0;
        }
        .kpi-sub {
            font-size: 0.75rem;
            color: var(--text-muted);
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }

        /* Tabs bar */
        .stTabs [data-baseweb="tab-list"] {
            gap: 0.25rem;
            background: transparent;
            border-bottom: 1px solid var(--border-subtle);
            padding-bottom: 0;
            margin-bottom: 0.9rem;
        }
        .stTabs [data-baseweb="tab"] {
            background: transparent;
            border: none;
            border-bottom: 2px solid transparent;
            border-radius: 0;
            padding: 0.55rem 0.95rem;
            font-family: var(--font-sans);
            font-weight: 600;
            font-size: 0.85rem;
            color: var(--text-secondary);
        }
        .stTabs [data-baseweb="tab"]:hover {
            color: #f8fafc;
        }
        .stTabs [aria-selected="true"] {
            background: transparent !important;
            color: var(--accent-cyan) !important;
            border-bottom: 2px solid var(--accent-cyan) !important;
        }

        /* Correlation Incident Cards */
        .incident-card {
            background: var(--bg-surface);
            border: 1px solid var(--border-subtle);
            border-left: 3px solid var(--sev-color, #f97316);
            border-radius: 8px;
            padding: 0.95rem 1.1rem;
            margin-bottom: 0.75rem;
        }
        .incident-top {
            display: flex;
            flex-wrap: wrap;
            justify-content: space-between;
            align-items: center;
            gap: 0.5rem;
            margin-bottom: 0.4rem;
        }
        .incident-title {
            font-size: 0.96rem;
            font-weight: 600;
            color: #f8fafc;
        }
        .sev-tag {
            font-family: var(--font-mono);
            font-size: 0.68rem;
            font-weight: 700;
            padding: 0.18rem 0.52rem;
            border-radius: 4px;
            color: var(--sev-color, #f97316);
            background: var(--sev-bg, rgba(249, 115, 22, 0.14));
            border: 1px solid var(--sev-color, #f97316);
        }
        .incident-body {
            font-size: 0.84rem;
            color: #cbd5e1;
            line-height: 1.45;
            margin-bottom: 0.55rem;
        }
        .incident-foot {
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            gap: 1rem;
            font-family: var(--font-mono);
            font-size: 0.72rem;
            color: var(--text-secondary);
        }
        .conf-bar {
            width: 84px;
            height: 5px;
            background: rgba(148, 163, 184, 0.18);
            border-radius: 999px;
            overflow: hidden;
            display: inline-block;
            vertical-align: middle;
            margin-left: 0.35rem;
        }
        .conf-bar-fill {
            height: 100%;
            background: linear-gradient(90deg, #38bdf8, #f97316);
        }
        </style>
        """.replace("__FONT_URL__", font_url)
    st.markdown(css, unsafe_allow_html=True)


def render_command_header(
    session_label: str,
    dry_run: bool,
    total_events: int,
    highest_severity: str,
) -> None:
    """Render sleek single-row tactical posture header."""
    safe_session = html.escape(session_label)
    safe_sev = html.escape(highest_severity)
    mode_cls = "chip-safe" if dry_run else "chip-armed"
    mode_lbl = "DRY-RUN SHIELD" if dry_run else "FIREWALL ARMED"
    sev_cls = "chip-warn" if highest_severity in ("CRITICAL", "HIGH") else ""

    st.markdown(
        f"""
        <div class="soc-header">
            <div class="soc-header-left">
                <div class="soc-kicker">
                    <span class="soc-live-dot"></span>
                    SENTINELIDS // SECURITY OPERATIONS CONSOLE
                </div>
                <div class="soc-title">Intrusion Detection &amp; Forensic Command</div>
                <div class="soc-meta-line">
                    Suricata Signatures &bull; Multi-Stage Correlation &bull;
                    Isolation Forest ML &bull; Deception Honeypot
                </div>
            </div>
            <div class="soc-header-right">
                <span class="status-chip">SCOPE: {safe_session}</span>
                <span class="status-chip {sev_cls}">PEAK: {safe_sev}</span>
                <span class="status-chip {mode_cls}">{mode_lbl}</span>
                <span class="status-chip">EVENTS: {int(total_events)}</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_kpi_strip(cards: list[dict[str, Any]]) -> None:
    """Render 5 baseline-aligned enterprise KPI cards."""
    blocks: list[str] = []
    for card in cards:
        dot_color = html.escape(str(card.get("accent", "#38bdf8")))
        label = html.escape(str(card.get("label", "")))
        value = html.escape(str(card.get("value", "0")))
        foot = html.escape(str(card.get("foot", "")))
        blocks.append(
            f'<div class="kpi-tile">'
            f'<div class="kpi-head">'
            f'<span class="kpi-label">{label}</span>'
            f'<span class="kpi-dot" style="--dot-color: {dot_color};"></span>'
            f"</div>"
            f'<div class="kpi-num">{value}</div>'
            f'<div class="kpi-sub">{foot}</div>'
            f"</div>"
        )
    st.markdown(f'<div class="kpi-row">{"".join(blocks)}</div>', unsafe_allow_html=True)


def render_escalation_card(row: dict[str, Any]) -> None:
    """Render an escalated correlation incident card with XSS-escaped fields."""
    severity = str(row.get("severity", "HIGH")).upper()
    sev_color, sev_bg = _SEVERITY_STYLES.get(severity, _SEVERITY_STYLES["HIGH"])
    rule_id = html.escape(str(row.get("rule_id", "")))
    title = html.escape(str(row.get("title", "")))
    desc = html.escape(str(row.get("description", "")))
    ts = html.escape(str(row.get("timestamp", "")))
    src_ip = html.escape(str(row.get("src_ip", "")))
    tactic = html.escape(str(row.get("mitre_tactic_name", "")))
    tech = html.escape(str(row.get("mitre_technique_id", "")))
    conf = max(0, min(100, int(row.get("confidence_score", 0) or 0)))

    st.markdown(
        f"""
        <div class="incident-card" style="--sev-color: {sev_color}; --sev-bg: {sev_bg};">
            <div class="incident-top">
                <div class="incident-title">{rule_id} &mdash; {title}</div>
                <span class="sev-tag" style="--sev-color: {sev_color}; --sev-bg: {sev_bg};">
                    {severity}
                </span>
            </div>
            <div class="incident-body">{desc}</div>
            <div class="incident-foot">
                <span>SRC: {src_ip}</span>
                <span>MITRE: {tactic} ({tech})</span>
                <span>TIME: {ts}</span>
                <span>
                    CONFIDENCE: {conf}%
                    <span class="conf-bar">
                        <span class="conf-bar-fill" style="width: {conf}%;"></span>
                    </span>
                </span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
