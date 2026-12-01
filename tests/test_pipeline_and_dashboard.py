"""End-to-end integration tests for sentinel.py replay pipeline and dashboard queries/charts."""

from __future__ import annotations

from pathlib import Path
import json
import yaml

from core.config import MLAnomalyConfig, load_settings
from dashboard.charts import (
    build_attack_matrix_heatmap,
    build_attack_tactic_bar,
    build_severity_donut,
    build_timeline_figure,
    build_top_sources_bar,
)
from dashboard.queries import (
    load_attack_breakdown_df,
    load_correlated_alerts_df,
    load_honeypot_hits_df,
    load_raw_alerts_df,
    load_responses_df,
    load_sessions_df,
    load_timeline_df,
)
from ml_anomaly.feature_extractor import extract_windows_from_records
from ml_anomaly.trainer import save_model_artifacts, train_and_evaluate
from sentinel import run_replay

FIXTURES = Path(__file__).resolve().parent / "fixtures"
PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_end_to_end_replay_pipeline_and_dashboard_artifacts(tmp_path: Path) -> None:
    # Build an isolated settings file under tmp_path.
    model_path = tmp_path / "iforest.joblib"
    metrics_path = tmp_path / "metrics.json"
    db_path = tmp_path / "forensics.db"
    audit_path = tmp_path / "audit.jsonl"

    # Train a quick baseline model from synthetic normal flows.
    normal_flows = []
    for w in range(15):
        for f in range(3):
            normal_flows.append(
                {
                    "timestamp": f"2026-12-01T11:{w:02d}:0{f}.000000+0000",
                    "flow_id": w * 10 + f,
                    "event_type": "flow",
                    "src_ip": "192.168.56.50",
                    "dest_ip": "192.168.56.1",
                    "dest_port": 443,
                    "proto": "TCP",
                    "flow": {
                        "pkts_toserver": 5,
                        "pkts_toclient": 5,
                        "bytes_toserver": 500,
                        "bytes_toclient": 2000,
                        "state": "closed",
                    },
                }
            )
    windows = extract_windows_from_records(normal_flows, window_seconds=10)
    ml_cfg = MLAnomalyConfig(
        enabled=True,
        window_seconds=10,
        min_packets_per_window=3,
        contamination=0.05,
        n_estimators=50,
        random_state=42,
        model_path=model_path,
        metrics_path=metrics_path,
    )
    bundle, metrics = train_and_evaluate(windows, ml_cfg)
    save_model_artifacts(bundle, metrics, model_path, metrics_path)

    hp_jsonl = tmp_path / "honeypot.jsonl"
    hp_jsonl.write_text(
        json.dumps(
            {
                "hit_id": "hp_replay_1",
                "timestamp": "2026-12-01T11:59:50.000000Z",
                "source": "honeypot",
                "service": "ssh_fake",
                "src_ip": "192.168.56.101",
                "src_port": 44444,
                "dest_port": 2222,
                "bytes_received": 12,
                "payload_preview": "SSH-2.0-Scan",
                "mitre_tactic_id": "TA0043",
                "mitre_technique_id": "T1595",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    custom_settings_path = tmp_path / "settings.yaml"
    settings_text = (PROJECT_ROOT / "config" / "settings.yaml").read_text(encoding="utf-8")
    base_raw = yaml.safe_load(settings_text)
    base_raw["storage"]["db_path"] = str(db_path)
    base_raw["response"]["audit_log_path"] = str(audit_path)
    base_raw["response"]["allowlist_path"] = str(PROJECT_ROOT / "config" / "allowlist.yaml")
    base_raw["response"]["notifications_enabled"] = False
    base_raw["ml_anomaly"]["model_path"] = str(model_path)
    base_raw["ml_anomaly"]["metrics_path"] = str(metrics_path)
    custom_settings_path.write_text(yaml.safe_dump(base_raw), encoding="utf-8")

    settings = load_settings(custom_settings_path, root_dir=PROJECT_ROOT)
    sid = run_replay(
        settings,
        eve_path=FIXTURES / "sample_eve.jsonl",
        honeypot_path=hp_jsonl,
        model_path=model_path,
    )

    sessions_df = load_sessions_df(db_path)
    raw_df = load_raw_alerts_df(db_path, sid)
    corr_df = load_correlated_alerts_df(db_path, sid)
    hp_df = load_honeypot_hits_df(db_path, sid)
    resp_df = load_responses_df(db_path, sid)
    attack_df = load_attack_breakdown_df(db_path, sid)
    timeline_df = load_timeline_df(db_path, sid)

    assert len(sessions_df) == 1
    assert len(raw_df) == 3
    assert len(hp_df) == 1
    assert set(corr_df["rule_id"]) >= {"CORR-001", "CORR-002", "CORR-003"}
    assert len(resp_df) >= 1
    assert all(resp_df["dry_run"] == 1)
    assert list(timeline_df["timestamp"]) == sorted(timeline_df["timestamp"])

    # Verify Plotly charts build cleanly on both populated and empty DataFrames.
    assert len(build_attack_tactic_bar(attack_df).data) >= 1
    assert len(build_attack_matrix_heatmap(attack_df).data) >= 1
    assert len(build_severity_donut(raw_df, corr_df).data) >= 1
    assert len(build_top_sources_bar(raw_df, corr_df).data) >= 1
    assert len(build_timeline_figure(timeline_df).data) >= 1
    assert build_timeline_figure(timeline_df.iloc[0:0]).data == ()
    assert build_severity_donut(raw_df.iloc[0:0], corr_df.iloc[0:0]).data == ()
    assert build_top_sources_bar(raw_df.iloc[0:0], corr_df.iloc[0:0]).data == ()


def test_streamlit_app_renders_without_exceptions() -> None:
    from streamlit.testing.v1 import AppTest

    at = AppTest.from_file(str(PROJECT_ROOT / "dashboard" / "app.py"), default_timeout=15)
    at.run()
    assert not at.exception
