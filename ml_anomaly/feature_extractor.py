"""Per-host sliding/tumbling traffic feature extraction from Suricata eve.json records."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable

from core.logging_utils import get_logger
from core.models import parse_utc_timestamp

logger = get_logger("sentinel.ml_features")


def _safe_nonneg_int(val: Any, default: int = 0) -> int:
    try:
        return max(0, int(val))
    except (TypeError, ValueError):
        return default


FEATURE_COLUMNS: tuple[str, ...] = (
    "packets_per_sec",
    "bytes_per_sec",
    "unique_dest_ports",
    "unique_dest_ips",
    "flows_per_sec",
    "avg_bytes_per_packet",
    "unestablished_flow_ratio",
)


@dataclass(frozen=True, slots=True)
class WindowFeatures:
    """Aggregated traffic features for one host across a single time bucket."""

    src_ip: str
    bucket_start: datetime
    window_seconds: int
    total_packets: int
    total_bytes: int
    flow_count: int
    features: dict[str, float]

    def to_vector(self) -> list[float]:
        """Return ordered feature values matching FEATURE_COLUMNS."""
        return [float(self.features[col]) for col in FEATURE_COLUMNS]


@dataclass
class _BucketAccumulator:
    src_ip: str
    bucket_id: int
    window_seconds: int
    dest_ports: set[int] = field(default_factory=set)
    dest_ips: set[str] = field(default_factory=set)
    flow_stats: dict[str, tuple[int, int, bool]] = field(default_factory=dict)

    def ingest(self, raw: dict[str, Any]) -> None:
        dest_ip = str(raw.get("dest_ip", "")).strip()
        if dest_ip:
            self.dest_ips.add(dest_ip)

        dest_port = raw.get("dest_port")
        if dest_port is not None:
            try:
                self.dest_ports.add(int(dest_port))
            except (TypeError, ValueError):
                pass

        event_type = str(raw.get("event_type", "")).lower()
        flow_key = str(raw.get("flow_id") or f"anon_{len(self.flow_stats)}_{event_type}")

        if event_type == "flow":
            flow_raw = raw.get("flow")
            flow = flow_raw if isinstance(flow_raw, dict) else {}
            pkts_to = _safe_nonneg_int(flow.get("pkts_toserver", 0))
            pkts_back = _safe_nonneg_int(flow.get("pkts_toclient", 0))
            pkts = pkts_to + pkts_back
            bts = _safe_nonneg_int(flow.get("bytes_toserver", 0)) + _safe_nonneg_int(
                flow.get("bytes_toclient", 0)
            )
            state = str(flow.get("state", "")).lower()
            unestablished = state != "established" or pkts_back == 0
            # Authoritative flow summary overrides any earlier provisional protocol stub.
            self.flow_stats[flow_key] = (max(pkts, 1), max(bts, 0), unestablished)
        elif flow_key not in self.flow_stats:
            # Immediate http/dns/alert micro-telemetry before flow closure.
            self.flow_stats[flow_key] = (1, 64, event_type == "alert")

    def finalize(self) -> WindowFeatures:
        total_packets = sum(item[0] for item in self.flow_stats.values())
        total_bytes = sum(item[1] for item in self.flow_stats.values())
        flow_count = len(self.flow_stats)
        unestablished_count = sum(1 for item in self.flow_stats.values() if item[2])

        w_sec = float(self.window_seconds)
        feature_map = {
            "packets_per_sec": total_packets / w_sec,
            "bytes_per_sec": total_bytes / w_sec,
            "unique_dest_ports": float(len(self.dest_ports)),
            "unique_dest_ips": float(len(self.dest_ips)),
            "flows_per_sec": flow_count / w_sec,
            "avg_bytes_per_packet": total_bytes / max(total_packets, 1),
            "unestablished_flow_ratio": unestablished_count / max(flow_count, 1),
        }
        bucket_start = datetime.fromtimestamp(self.bucket_id * self.window_seconds, tz=timezone.utc)
        return WindowFeatures(
            src_ip=self.src_ip,
            bucket_start=bucket_start,
            window_seconds=self.window_seconds,
            total_packets=total_packets,
            total_bytes=total_bytes,
            flow_count=flow_count,
            features=feature_map,
        )


class StreamingFeatureAggregator:
    """Incrementally aggregates Suricata events into completed time-window vectors."""

    def __init__(self, window_seconds: int = 10) -> None:
        if window_seconds < 1:
            raise ValueError("window_seconds must be >= 1")
        self.window_seconds = window_seconds
        self._buckets: dict[tuple[str, int], _BucketAccumulator] = {}
        self._max_bucket_seen: int | None = None

    def add_record(self, raw: dict[str, Any]) -> list[WindowFeatures]:
        """Ingest a Suricata JSON dict and flush any windows older than the active bucket."""
        event_type = str(raw.get("event_type", "")).lower()
        if not event_type or event_type == "stats":
            return []
        src_ip = str(raw.get("src_ip", "")).strip()
        if not src_ip:
            return []

        try:
            ts = parse_utc_timestamp(raw.get("timestamp"))
        except (TypeError, ValueError) as exc:
            logger.warning("Skipping ML feature record with invalid timestamp: %s", exc)
            return []
        bucket_id = int(ts.timestamp()) // self.window_seconds
        if self._max_bucket_seen is None or bucket_id > self._max_bucket_seen:
            self._max_bucket_seen = bucket_id

        key = (src_ip, bucket_id)
        acc = self._buckets.get(key)
        if acc is None:
            acc = _BucketAccumulator(
                src_ip=src_ip,
                bucket_id=bucket_id,
                window_seconds=self.window_seconds,
            )
            self._buckets[key] = acc
        acc.ingest(raw)

        return self._flush_older_than(self._max_bucket_seen)

    def flush_expired(self, now_ts: datetime | None = None) -> list[WindowFeatures]:
        """Flush buffered buckets whose wall-clock window completed at least 1 window ago."""
        if not self._buckets:
            return []
        current = now_ts or datetime.now(timezone.utc)
        cutoff_bucket_id = (int(current.timestamp()) // self.window_seconds) - 1
        return self._flush_older_than(cutoff_bucket_id)

    def _flush_older_than(self, active_bucket_id: int) -> list[WindowFeatures]:
        ready_keys = [k for k in self._buckets if k[1] < active_bucket_id]
        ready_keys.sort(key=lambda item: (item[1], item[0]))
        return [self._buckets.pop(k).finalize() for k in ready_keys]

    def flush_all(self) -> list[WindowFeatures]:
        """Flush all remaining open windows (used at end of offline PCAP replay)."""
        keys = sorted(self._buckets.keys(), key=lambda item: (item[1], item[0]))
        return [self._buckets.pop(k).finalize() for k in keys]


def extract_windows_from_records(
    records: Iterable[dict[str, Any]],
    window_seconds: int = 10,
) -> list[WindowFeatures]:
    """Extract sorted feature windows from a sequence of raw Suricata eve.json records."""
    aggregator = StreamingFeatureAggregator(window_seconds=window_seconds)
    completed: list[WindowFeatures] = []
    for rec in records:
        completed.extend(aggregator.add_record(rec))
    completed.extend(aggregator.flush_all())
    return completed
