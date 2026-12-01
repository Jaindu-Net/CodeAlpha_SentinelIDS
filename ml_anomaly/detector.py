"""Real-time and replay ML anomaly detector using trained Isolation Forest bundle."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import joblib
import numpy as np

from core.logging_utils import get_logger
from core.mitre import resolve_mitre
from core.models import AnomalyResult, MitreTag
from ml_anomaly.feature_extractor import FEATURE_COLUMNS, WindowFeatures

logger = get_logger("sentinel.ml_detector")


class AnomalyDetector:
    """Scores WindowFeatures vectors and attributes outliers to MITRE ATT&CK heuristics."""

    def __init__(self, bundle: dict[str, Any], min_packets_per_window: int = 3) -> None:
        self.bundle = bundle
        self.pipeline = bundle["pipeline"]
        self.feature_columns: list[str] = list(bundle.get("feature_columns", FEATURE_COLUMNS))
        self.feature_stats: dict[str, dict[str, float]] = bundle.get("feature_stats", {})
        self.min_packets_per_window = min_packets_per_window

    @classmethod
    def from_model_path(
        cls,
        model_path: Path | str,
        min_packets_per_window: int = 3,
    ) -> "AnomalyDetector | None":
        """Load trained model bundle from disk, returning None if not yet trained."""
        path = Path(model_path)
        if not path.exists():
            logger.warning("ML model not found at %s; anomaly scoring disabled.", path)
            return None
        bundle = joblib.load(path)
        return cls(bundle=bundle, min_packets_per_window=min_packets_per_window)

    def score_window(self, window: WindowFeatures) -> AnomalyResult | None:
        """Evaluate one host traffic window and return AnomalyResult if flagged (or scored)."""
        if window.total_packets < self.min_packets_per_window:
            return None

        vector = np.asarray(
            [[float(window.features[col]) for col in self.feature_columns]],
            dtype=np.float64,
        )
        pred = int(self.pipeline.predict(vector)[0])
        score = float(self.pipeline.decision_function(vector)[0])
        is_anomaly = pred == -1

        contributions = self._rank_contributing_features(window.features)
        mitre_tag = self._infer_mitre_tag(contributions)

        return AnomalyResult(
            timestamp=window.bucket_start,
            src_ip=window.src_ip,
            is_anomaly=is_anomaly,
            anomaly_score=score,
            window_seconds=window.window_seconds,
            packet_count=window.total_packets,
            features=dict(window.features),
            contributing_features=contributions[:3],
            mitre=mitre_tag,
        )

    def _rank_contributing_features(
        self, features: dict[str, float]
    ) -> tuple[tuple[str, float], ...]:
        z_scores: list[tuple[str, float]] = []
        for col in self.feature_columns:
            stats = self.feature_stats.get(col, {})
            mean = float(stats.get("mean", 0.0))
            std = max(float(stats.get("std", 1.0)), 1e-6)
            z_val = (float(features[col]) - mean) / std
            z_scores.append((col, round(z_val, 3)))
        z_scores.sort(key=lambda item: abs(item[1]), reverse=True)
        return tuple(z_scores)

    @staticmethod
    def _infer_mitre_tag(contributions: tuple[tuple[str, float], ...]) -> MitreTag:
        if not contributions:
            return resolve_mitre(technique_id="T1046")
        top_feature = contributions[0][0]
        if top_feature in ("packets_per_sec", "bytes_per_sec", "flows_per_sec"):
            return resolve_mitre(technique_id="T1498.001")
        if top_feature in ("unique_dest_ports", "unique_dest_ips", "unestablished_flow_ratio"):
            return resolve_mitre(technique_id="T1046")
        return resolve_mitre(technique_id="T1071")
