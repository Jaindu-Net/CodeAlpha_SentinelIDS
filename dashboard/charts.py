"""Plotly visualization builders tailored for card-contained SOC telemetry."""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

from core.mitre import TACTIC_MATRIX_ORDER

_SEVERITY_COLORS: dict[str, str] = {
    "CRITICAL": "#ef4444",
    "HIGH": "#f97316",
    "MEDIUM": "#eab308",
    "LOW": "#38bdf8",
    "INFO": "#94a3b8",
}

_CARD_CHART_LAYOUT = dict(
    template="plotly_dark",
    paper_bgcolor="rgba(0,0,0,0)",
    plot_bgcolor="rgba(0,0,0,0)",
    font=dict(family="Plus Jakarta Sans, Segoe UI, sans-serif", color="#cbd5e1", size=12),
    title_font=dict(size=14, color="#f8fafc"),
)


def _empty_figure(title: str, height: int = 310) -> go.Figure:
    fig = go.Figure()
    fig.update_layout(
        **_CARD_CHART_LAYOUT,
        title=dict(text=title, x=0.0, xanchor="left"),
        height=height,
        xaxis=dict(visible=False),
        yaxis=dict(visible=False),
        margin=dict(t=44, b=20, l=20, r=20),
        annotations=[
            dict(
                text="Awaiting telemetry for current filter",
                showarrow=False,
                font=dict(size=13, color="#64748b"),
            )
        ],
    )
    return fig


def build_attack_tactic_bar(attack_df: pd.DataFrame) -> go.Figure:
    """Create a tactic-level MITRE ATT&CK breakdown chart ordered across kill-chain stages."""
    if attack_df.empty:
        return _empty_figure("MITRE ATT&CK Tactic Breakdown", height=320)

    grouped = attack_df.groupby("mitre_tactic_name", as_index=False)["hit_count"].sum()
    order_index = {name: idx for idx, name in enumerate(TACTIC_MATRIX_ORDER)}
    grouped["order"] = grouped["mitre_tactic_name"].map(lambda t: order_index.get(t, 999))
    grouped = grouped.sort_values("order")

    fig = go.Figure(
        data=[
            go.Bar(
                x=grouped["mitre_tactic_name"],
                y=grouped["hit_count"],
                text=grouped["hit_count"],
                textposition="outside",
                width=0.45 if len(grouped) <= 4 else 0.62,
                marker=dict(
                    color=grouped["hit_count"],
                    colorscale=[[0.0, "#0284c7"], [0.55, "#f97316"], [1.0, "#ef4444"]],
                    line=dict(color="rgba(255,255,255,0.12)", width=1),
                ),
                hovertemplate="<b>%{x}</b><br>Detections: %{y}<extra></extra>",
            )
        ]
    )
    max_y = max(int(grouped["hit_count"].max()), 1)
    fig.update_layout(
        **_CARD_CHART_LAYOUT,
        title=dict(text="MITRE ATT&CK Tactic Breakdown", x=0.0, xanchor="left"),
        height=320,
        margin=dict(t=48, b=36, l=36, r=16),
        xaxis=dict(showgrid=False, tickfont=dict(size=11)),
        yaxis=dict(
            gridcolor="rgba(148,163,184,0.1)",
            zeroline=False,
            range=[0, max_y * 1.22],
        ),
    )
    return fig


def build_attack_matrix_heatmap(attack_df: pd.DataFrame) -> go.Figure:
    """Create a Technique vs Tactic intensity heatmap."""
    if attack_df.empty:
        return _empty_figure("MITRE ATT&CK Matrix Heatmap", height=340)

    df = attack_df.copy()
    df["technique_label"] = df["mitre_technique_id"] + " · " + df["mitre_technique_name"]
    pivot = df.pivot_table(
        index="technique_label",
        columns="mitre_tactic_name",
        values="hit_count",
        aggfunc="sum",
        fill_value=0,
    )
    ordered_cols = [t for t in TACTIC_MATRIX_ORDER if t in pivot.columns] + [
        c for c in pivot.columns if c not in TACTIC_MATRIX_ORDER
    ]
    pivot = pivot[ordered_cols]

    fig = go.Figure(
        data=go.Heatmap(
            z=pivot.values,
            x=list(pivot.columns),
            y=list(pivot.index),
            colorscale=[
                [0.0, "#0f172a"],
                [0.25, "#0369a1"],
                [0.65, "#f97316"],
                [1.0, "#ef4444"],
            ],
            text=pivot.values,
            texttemplate="%{text}",
            showscale=False,
            xgap=4,
            ygap=4,
            hovertemplate="Tactic: %{x}<br>Technique: %{y}<br>Hits: %{z}<extra></extra>",
        )
    )
    fig.update_layout(
        **_CARD_CHART_LAYOUT,
        title=dict(text="Tactic x Technique Coverage Matrix", x=0.0, xanchor="left"),
        height=max(320, 48 * len(pivot.index) + 110),
        margin=dict(t=48, b=36, l=20, r=16),
        xaxis=dict(side="bottom", tickfont=dict(size=11)),
        yaxis=dict(tickfont=dict(size=11)),
    )
    return fig


def build_severity_donut(raw_df: pd.DataFrame, corr_df: pd.DataFrame) -> go.Figure:
    """Build a crisp horizontal-label severity distribution donut."""
    frames: list[pd.Series] = []
    if not raw_df.empty and "severity" in raw_df.columns:
        frames.append(raw_df["severity"])
    if not corr_df.empty and "severity" in corr_df.columns:
        frames.append(corr_df["severity"])

    if not frames:
        return _empty_figure("Alert Severity Posture", height=310)

    combined = pd.concat(frames, ignore_index=True)
    counts = combined.value_counts().reset_index()
    counts.columns = ["severity", "count"]
    colors = [_SEVERITY_COLORS.get(str(sev).upper(), "#94a3b8") for sev in counts["severity"]]

    fig = go.Figure(
        data=[
            go.Pie(
                labels=counts["severity"],
                values=counts["count"],
                hole=0.68,
                marker=dict(colors=colors, line=dict(color="#111827", width=3)),
                textinfo="percent",
                insidetextorientation="horizontal",
                textfont=dict(size=12, color="#f8fafc"),
                hovertemplate="<b>%{label}</b>: %{value} alert(s) (%{percent})<extra></extra>",
            )
        ]
    )
    fig.update_layout(
        **_CARD_CHART_LAYOUT,
        title=dict(text="Alert Severity Posture", x=0.0, xanchor="left"),
        height=310,
        showlegend=True,
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=-0.16,
            xanchor="center",
            x=0.5,
            font=dict(size=11),
        ),
        annotations=[
            dict(
                text=(
                    f"<b>{int(counts['count'].sum())}</b><br>"
                    "<span style='font-size:11px;color:#94a3b8'>ALERTS</span>"
                ),
                x=0.5,
                y=0.5,
                font=dict(size=20, color="#f8fafc"),
                showarrow=False,
            )
        ],
        margin=dict(t=46, b=42, l=16, r=16),
    )
    return fig


def build_top_sources_bar(raw_df: pd.DataFrame, corr_df: pd.DataFrame) -> go.Figure:
    """Rank top offending source IPs with proportional bar thickness (even for 1 IP)."""
    frames: list[pd.DataFrame] = []
    if not raw_df.empty and "src_ip" in raw_df.columns:
        frames.append(raw_df[["src_ip"]].assign(kind="Raw / ML"))
    if not corr_df.empty and "src_ip" in corr_df.columns:
        frames.append(corr_df[["src_ip"]].assign(kind="Correlated"))

    if not frames:
        return _empty_figure("Top Offending Source IPs", height=310)

    combined = pd.concat(frames, ignore_index=True)
    grouped = combined.groupby(["src_ip", "kind"], as_index=False).size()
    top_ips = list(
        grouped.groupby("src_ip")["size"].sum().sort_values(ascending=True).tail(7).index
    )
    grouped = grouped[grouped["src_ip"].isin(top_ips)]

    fig = go.Figure()
    bar_width = 0.34 if len(top_ips) <= 2 else 0.52
    for stage_name, color in (("Raw / ML", "#38bdf8"), ("Correlated", "#f97316")):
        sub = grouped[grouped["kind"] == stage_name].set_index("src_ip")
        y_vals = top_ips
        x_vals = [int(sub.loc[ip, "size"]) if ip in sub.index else 0 for ip in top_ips]
        fig.add_trace(
            go.Bar(
                name=stage_name,
                x=x_vals,
                y=y_vals,
                orientation="h",
                width=bar_width,
                marker=dict(color=color, line=dict(color="rgba(17,24,39,0.8)", width=1)),
                hovertemplate=f"<b>%{{y}}</b><br>{stage_name}: %{{x}}<extra></extra>",
            )
        )

    # Pad y-range slightly when few IPs exist so a single IP doesn't look bloated.
    y_range = [-0.8, 1.4] if len(top_ips) == 1 else None
    fig.update_layout(
        **_CARD_CHART_LAYOUT,
        title=dict(text="Top Offending Source IPs", x=0.0, xanchor="left"),
        barmode="stack",
        height=310,
        margin=dict(t=52, b=38, l=16, r=20),
        xaxis=dict(gridcolor="rgba(148,163,184,0.1)", zeroline=False, title="Alerts"),
        yaxis=dict(
            showgrid=False,
            type="category",
            categoryorder="array",
            categoryarray=top_ips,
            range=y_range,
            tickfont=dict(family="JetBrains Mono, Consolas, monospace", size=11),
        ),
        legend=dict(
            orientation="h",
            yanchor="bottom",
            y=1.02,
            xanchor="right",
            x=1.0,
            font=dict(size=11),
        ),
    )
    return fig


def build_timeline_figure(timeline_df: pd.DataFrame) -> go.Figure:
    """Plot chronological swimlane across raw alerts, honeypot, correlations, and responses."""
    if timeline_df.empty:
        return _empty_figure("Chronological Forensic Timeline Reconstruction", height=370)

    df = timeline_df.copy()
    df["parsed_ts"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
    df = df.dropna(subset=["parsed_ts"]).sort_values("parsed_ts")

    fig = px.scatter(
        df,
        x="parsed_ts",
        y="event_category",
        color="severity",
        color_discrete_map=_SEVERITY_COLORS,
        hover_data=["src_ip", "title", "mitre_technique_id", "mitre_tactic_name"],
        labels={"parsed_ts": "UTC Timestamp", "event_category": "Pipeline Stage"},
        title="Chronological Forensic Timeline Reconstruction",
    )
    fig.update_traces(marker=dict(size=11, symbol="diamond", line=dict(width=1, color="#f8fafc")))
    fig.update_layout(
        **_CARD_CHART_LAYOUT,
        title=dict(text="Chronological Forensic Timeline Reconstruction", x=0.0, xanchor="left"),
        height=370,
        margin=dict(t=48, b=36, l=20, r=20),
        xaxis=dict(gridcolor="rgba(148,163,184,0.1)"),
        yaxis=dict(gridcolor="rgba(148,163,184,0.1)"),
        legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1.0),
    )
    return fig
