"""Multi-stage ingestion, normalization, and correlation engine for SentinelIDS."""

from correlation.engine import CorrelationEngine
from correlation.eve_tailer import MultiFileTailer, read_replay_events
from correlation.normalizer import is_alert_event, normalize_raw_record
from correlation.window_store import HostWindowStore

__all__ = [
    "CorrelationEngine",
    "HostWindowStore",
    "MultiFileTailer",
    "is_alert_event",
    "normalize_raw_record",
    "read_replay_events",
]
