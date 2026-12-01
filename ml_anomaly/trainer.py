"""Isolation Forest baseline training, empirical FPR measurement, and persistence."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from core.config import MLAnomalyConfig, load_settings
from core.logging_utils import get_logger
from correlation.eve_tailer import read_replay_events
from ml_anomaly.feature_extractor import (
    FEATURE_COLUMNS,
    WindowFeatures,
    extract_windows_from_records,
)

logger = get_logger("sentinel.ml_trainer")


def _compute_feature_stats(matrix: np.ndarray) -> dict[str, dict[str, float]]:
    stats: dict[str, dict[str, float]] = {}
    for idx, col in enumerate(FEATURE_COLUMNS):
        values = matrix[:, idx]
        stats[col] = {
            "mean": float(np.mean(values)),
            "std": float(np.std(values)),
            "p95": float(np.percentile(values, 95)),
            "max": float(np.max(values)),
        }
    return stats


def train_and_evaluate(
    windows: list[WindowFeatures],
    config: MLAnomalyConfig,
    validation_fraction: float = 0.25,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Train StandardScaler + IsolationForest on benign windows and measure holdout FPR."""
    eligible = [w for w in windows if w.total_packets >= config.min_packets_per_window]
    if len(eligible) < 5:
        raise ValueError(
            f"Need at least 5 traffic windows (with >= {config.min_packets_per_window} packets) "
            f"to fit Isolation Forest baseline; got {len(eligible)}."
        )

    matrix = np.asarray([w.to_vector() for w in eligible], dtype=np.float64)
    if len(eligible) >= 8 and 0.0 < validation_fraction < 0.5:
        rng = np.random.default_rng(config.random_state)
        perm = rng.permutation(len(eligible))
        val_count = max(2, int(round(len(eligible) * validation_fraction)))
        train_x = matrix[perm[:-val_count]]
        val_x = matrix[perm[-val_count:]]
        validation_mode = "holdout_shuffled"
    else:
        logger.warning(
            "Only %d ML training windows available; measuring in-sample FPR fallback.",
            len(eligible),
        )
        train_x = matrix
        val_x = matrix
        validation_mode = "in_sample_fallback"

    pipeline = Pipeline(
        steps=[
            ("scaler", StandardScaler()),
            (
                "iforest",
                IsolationForest(
                    n_estimators=config.n_estimators,
                    contamination=config.contamination,
                    random_state=config.random_state,
                    n_jobs=1,
                ),
            ),
        ]
    )
    pipeline.fit(train_x)

    val_preds = pipeline.predict(val_x)
    val_scores = pipeline.decision_function(val_x)
    false_positives = int(np.sum(val_preds == -1))
    measured_fpr = float(false_positives / len(val_x))

    # Refit on full baseline dataset for production scoring after estimating holdout FPR.
    if validation_mode != "in_sample_fallback":
        pipeline.fit(matrix)

    feature_stats = _compute_feature_stats(matrix)
    bundle = {
        "schema_version": 1,
        "feature_columns": list(FEATURE_COLUMNS),
        "window_seconds": config.window_seconds,
        "min_packets_per_window": config.min_packets_per_window,
        "feature_stats": feature_stats,
        "pipeline": pipeline,
    }
    metrics = {
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "total_windows": len(eligible),
        "train_windows": int(len(train_x)),
        "validation_windows": int(len(val_x)),
        "validation_false_positives": false_positives,
        "measured_false_positive_rate": round(measured_fpr, 4),
        "validation_mode": validation_mode,
        "configured_contamination": config.contamination,
        "decision_score_min": float(np.min(val_scores)),
        "decision_score_median": float(np.median(val_scores)),
        "feature_stats": feature_stats,
    }
    return bundle, metrics


def save_model_artifacts(
    bundle: dict[str, Any],
    metrics: dict[str, Any],
    model_path: Path,
    metrics_path: Path,
) -> None:
    """Persist trained scikit-learn pipeline and JSON evaluation metrics."""
    model_path.parent.mkdir(parents=True, exist_ok=True)
    metrics_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, model_path)
    metrics_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Train SentinelIDS Isolation Forest baseline")
    parser.add_argument("--eve", required=True, help="Path to baseline benign Suricata eve.json")
    parser.add_argument("--settings", default="config/settings.yaml", help="Path to settings.yaml")
    args = parser.parse_args()

    settings = load_settings(args.settings)
    records = [raw for _, raw in read_replay_events(args.eve)]
    windows = extract_windows_from_records(
        records, window_seconds=settings.ml_anomaly.window_seconds
    )
    bundle, metrics = train_and_evaluate(windows, settings.ml_anomaly)
    save_model_artifacts(
        bundle,
        metrics,
        settings.ml_anomaly.model_path,
        settings.ml_anomaly.metrics_path,
    )
    logger.info(
        "Trained Isolation Forest on %d windows; validation FPR=%.2f%% (%d/%d). Saved to %s",
        metrics["total_windows"],
        metrics["measured_false_positive_rate"] * 100.0,
        metrics["validation_false_positives"],
        metrics["validation_windows"],
        settings.ml_anomaly.model_path,
    )


if __name__ == "__main__":
    main()
