"""Unit tests for Phase 5 ML feature extraction, Isolation Forest training, FPR, and detection."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import random

from core.config import MLAnomalyConfig
from ml_anomaly.detector import AnomalyDetector
from ml_anomaly.feature_extractor import extract_windows_from_records
from ml_anomaly.trainer import save_model_artifacts, train_and_evaluate


def _make_synthetic_eve_stream(
    num_normal_windows: int = 40,
    include_slow_scan_outlier: bool = True,
) -> list[dict]:
    rng = random.Random(42)
    base_ts = datetime(2026, 12, 1, 14, 0, 0, tzinfo=timezone.utc)
    records: list[dict] = []

    for w_idx in range(num_normal_windows):
        window_ts = base_ts + timedelta(seconds=w_idx * 10)
        # Normal client touches 1-2 standard ports (80/443) with moderate established payloads.
        for f_idx in range(rng.randint(3, 5)):
            ts = (window_ts + timedelta(seconds=f_idx)).strftime("%Y-%m-%dT%H:%M:%S.000000+0000")
            records.append(
                {
                    "timestamp": ts,
                    "flow_id": w_idx * 100 + f_idx,
                    "event_type": "flow",
                    "src_ip": "192.168.56.10",
                    "dest_ip": "192.168.56.1",
                    "dest_port": rng.choice([80, 443]),
                    "proto": "TCP",
                    "flow": {
                        "pkts_toserver": rng.randint(4, 7),
                        "pkts_toclient": rng.randint(4, 7),
                        "bytes_toserver": rng.randint(450, 900),
                        "bytes_toclient": rng.randint(1200, 3500),
                        "state": "closed",
                    },
                }
            )

    if include_slow_scan_outlier:
        # Outlier window: below Suricata's 15-port threshold (10 ports in 10s).
        outlier_ts = base_ts + timedelta(seconds=num_normal_windows * 10)
        for p_idx in range(10):
            ts = (outlier_ts + timedelta(milliseconds=p_idx * 500)).strftime(
                "%Y-%m-%dT%H:%M:%S.%f+0000"
            )
            records.append(
                {
                    "timestamp": ts,
                    "flow_id": 99000 + p_idx,
                    "event_type": "flow",
                    "src_ip": "192.168.56.99",
                    "dest_ip": "192.168.56.1",
                    "dest_port": 1000 + p_idx,
                    "proto": "TCP",
                    "flow": {
                        "pkts_toserver": 1,
                        "pkts_toclient": 0,
                        "bytes_toserver": 60,
                        "bytes_toclient": 0,
                        "state": "new",
                    },
                }
            )

    return records


def test_feature_extraction_training_fpr_and_outlier_detection(tmp_path: Path) -> None:
    cfg = MLAnomalyConfig(
        enabled=True,
        window_seconds=10,
        min_packets_per_window=3,
        contamination=0.03,
        n_estimators=150,
        random_state=42,
        model_path=tmp_path / "iforest.joblib",
        metrics_path=tmp_path / "metrics.json",
    )

    benign_records = _make_synthetic_eve_stream(
        num_normal_windows=40, include_slow_scan_outlier=False
    )
    benign_windows = extract_windows_from_records(benign_records, window_seconds=10)
    assert len(benign_windows) == 40

    bundle, metrics = train_and_evaluate(benign_windows, cfg)
    assert metrics["measured_false_positive_rate"] <= 0.15

    save_model_artifacts(bundle, metrics, cfg.model_path, cfg.metrics_path)
    detector = AnomalyDetector.from_model_path(cfg.model_path, min_packets_per_window=3)
    assert detector is not None

    # Evaluate mixed stream including slow-scan-like multi-port outlier missed by Suricata rules.
    mixed_records = _make_synthetic_eve_stream(
        num_normal_windows=5, include_slow_scan_outlier=True
    )
    mixed_windows = extract_windows_from_records(mixed_records, window_seconds=10)
    results = [detector.score_window(w) for w in mixed_windows]
    anomalies = [res for res in results if res is not None and res.is_anomaly]

    assert any(res.src_ip == "192.168.56.99" for res in anomalies)
    outlier = next(res for res in anomalies if res.src_ip == "192.168.56.99")
    assert outlier.mitre.technique_id == "T1046"
    assert outlier.contributing_features[0][0] in {
        "unique_dest_ports",
        "unestablished_flow_ratio",
        "flows_per_sec",
        "avg_bytes_per_packet",
    }
