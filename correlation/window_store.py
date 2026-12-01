"""Event-time rolling per-host window state for multi-stage alert correlation."""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import datetime, timedelta
from typing import Callable

from core.models import NormalizedEvent


class HostWindowStore:
    """Maintains bounded event-time rolling histories keyed by source IP."""

    def __init__(self, max_window_seconds: int = 300) -> None:
        if max_window_seconds < 1:
            raise ValueError("max_window_seconds must be >= 1")
        self.max_window_seconds = max_window_seconds
        self._events_by_host: dict[str, deque[NormalizedEvent]] = defaultdict(deque)
        self._latest_ts: datetime | None = None
        self._add_count = 0

    def add(self, event: NormalizedEvent) -> None:
        """Append an event and evict stale records relative to event timestamps."""
        self._add_count += 1
        if self._latest_ts is None or event.timestamp > self._latest_ts:
            self._latest_ts = event.timestamp

        host_queue = self._events_by_host[event.src_ip]
        # Maintain chronological order even under minor 1-2s cross-source skew.
        if not host_queue or host_queue[-1].timestamp <= event.timestamp:
            host_queue.append(event)
        else:
            inserted = sorted([*host_queue, event], key=lambda item: item.timestamp)
            host_queue.clear()
            host_queue.extend(inserted)

        self._evict_host(event.src_ip, self._latest_ts)
        if self._add_count % 100 == 0 or len(self._events_by_host) > 256:
            self._evict_all_stale(self._latest_ts)

    def _evict_all_stale(self, reference_ts: datetime) -> None:
        for ip_addr in list(self._events_by_host):
            self._evict_host(ip_addr, reference_ts)

    def _evict_host(self, src_ip: str, reference_ts: datetime) -> None:
        cutoff = reference_ts - timedelta(seconds=self.max_window_seconds)
        host_queue = self._events_by_host.get(src_ip)
        if not host_queue:
            return
        while host_queue and host_queue[0].timestamp < cutoff:
            host_queue.popleft()
        if not host_queue:
            self._events_by_host.pop(src_ip, None)

    def events_in_window(
        self,
        src_ip: str,
        within_seconds: int,
        reference_ts: datetime,
        predicate: Callable[[NormalizedEvent], bool] | None = None,
    ) -> list[NormalizedEvent]:
        """Return events for src_ip inside [reference_ts - within_seconds, reference_ts]."""
        host_queue = self._events_by_host.get(src_ip)
        if not host_queue:
            return []
        cutoff = reference_ts - timedelta(seconds=within_seconds)
        results: list[NormalizedEvent] = []
        for ev in host_queue:
            if cutoff <= ev.timestamp <= reference_ts:
                if predicate is None or predicate(ev):
                    results.append(ev)
        return results

    def unique_dest_ports(
        self,
        src_ip: str,
        within_seconds: int,
        reference_ts: datetime,
    ) -> set[int]:
        """Count distinct destination ports touched by src_ip inside a rolling window."""
        events = self.events_in_window(src_ip, within_seconds, reference_ts)
        return {ev.dest_port for ev in events if ev.dest_port is not None}
