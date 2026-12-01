"""Supplementary ML anomaly detection layer (Isolation Forest) for SentinelIDS."""

from ml_anomaly.detector import AnomalyDetector
from ml_anomaly.feature_extractor import (
    FEATURE_COLUMNS,
    StreamingFeatureAggregator,
    WindowFeatures,
    extract_windows_from_records,
)
from ml_anomaly.trainer import train_and_evaluate

__all__ = [
    "AnomalyDetector",
    "FEATURE_COLUMNS",
    "StreamingFeatureAggregator",
    "WindowFeatures",
    "extract_windows_from_records",
    "train_and_evaluate",
]
