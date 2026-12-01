"""Resilient Windows eve.json / JSONL live tailer and deterministic replay reader."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import threading
import time
from typing import Any, Callable, Iterator

from core.logging_utils import get_logger
from core.models import parse_utc_timestamp

logger = get_logger("sentinel.tailer")


@dataclass
class _TailState:
    path: Path
    source_hint: str
    offset: int = 0
    file_id: tuple[int, int] | None = None
    partial_line: str = ""


def _stat_file_id(stat_result: os.stat_result) -> tuple[int, int]:
    """Build a Windows-safe rotation signature from inode and creation/size cues."""
    ctime_ns = getattr(stat_result, "st_ctime_ns", int(stat_result.st_ctime * 1_000_000_000))
    return (int(getattr(stat_result, "st_ino", 0)), int(ctime_ns))


class MultiFileTailer:
    """Watches eve.json and honeypot JSONL files with partial-line and rotation safety."""

    def __init__(
        self,
        sources: dict[Path, str],
        poll_interval_seconds: float = 0.25,
        start_at_end: bool = False,
    ) -> None:
        self._states: dict[Path, _TailState] = {}
        self.poll_interval_seconds = max(0.05, poll_interval_seconds)
        self._wakeup_event = threading.Event()

        for raw_path, hint in sources.items():
            resolved = Path(raw_path).resolve()
            state = _TailState(path=resolved, source_hint=hint)
            if start_at_end and resolved.exists():
                st = resolved.stat()
                state.offset = st.st_size
                state.file_id = _stat_file_id(st)
            self._states[resolved] = state

    def poll_once(self) -> list[tuple[str, dict[str, Any]]]:
        """Read all newly completed JSON lines across configured files."""
        records: list[tuple[str, dict[str, Any]]] = []
        for state in self._states.values():
            records.extend(self._read_new_lines(state))
        return records

    def _read_new_lines(self, state: _TailState) -> list[tuple[str, dict[str, Any]]]:
        st = self._sync_file_rotation(state)
        if st is None or st.st_size == state.offset:
            return []

        raw_bytes = self._read_tail_bytes(state)
        if not raw_bytes:
            return []
        return self._parse_raw_bytes(state, raw_bytes)

    def _sync_file_rotation(self, state: _TailState) -> os.stat_result | None:
        if not state.path.exists():
            return None
        try:
            st = state.path.stat()
        except OSError as exc:
            logger.debug("Stat failed for %s: %s", state.path, exc)
            return None

        current_id = _stat_file_id(st)
        if st.st_size < state.offset or (
            state.file_id is not None and current_id != state.file_id
        ):
            logger.info(
                "Detected log rotation/truncation on %s; resetting offset.", state.path.name
            )
            state.offset = 0
            state.partial_line = ""

        state.file_id = current_id
        return st

    def _read_tail_bytes(self, state: _TailState) -> bytes:
        try:
            with state.path.open("rb") as handle:
                handle.seek(state.offset)
                raw_bytes = handle.read()
                state.offset = handle.tell()
            return raw_bytes
        except OSError as exc:
            logger.warning("Read error on %s: %s", state.path, exc)
            return b""

    def _parse_raw_bytes(
        self, state: _TailState, raw_bytes: bytes
    ) -> list[tuple[str, dict[str, Any]]]:
        text = state.partial_line + raw_bytes.decode("utf-8", errors="replace")
        lines = text.splitlines(keepends=True)

        if lines and not lines[-1].endswith(("\n", "\r")):
            state.partial_line = lines.pop()
        else:
            state.partial_line = ""

        results: list[tuple[str, dict[str, Any]]] = []
        for raw_line in lines:
            stripped = raw_line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError as exc:
                logger.warning("Skipping malformed JSON line in %s: %s", state.path.name, exc)
                continue
            if isinstance(parsed, dict):
                results.append((state.source_hint, parsed))

        return results

    def stream(
        self,
        stop_event: threading.Event,
        on_idle: Callable[[], None] | None = None,
    ) -> Iterator[tuple[str, dict[str, Any]]]:
        """Continuously yield parsed records using watchdog notifications + fallback polling."""
        observer = self._start_watchdog_observer()
        try:
            while not stop_event.is_set():
                batch = self.poll_once()
                if batch:
                    for item in batch:
                        yield item
                else:
                    if on_idle is not None:
                        on_idle()
                    self._wakeup_event.wait(timeout=self.poll_interval_seconds)
                    self._wakeup_event.clear()
            # Drain final lines on graceful shutdown.
            for item in self.poll_once():
                yield item
        finally:
            if observer is not None:
                observer.stop()
                observer.join(timeout=2.0)

    def _start_watchdog_observer(self) -> Any:
        try:
            from watchdog.events import FileSystemEventHandler
            from watchdog.observers import Observer
        except ImportError:
            logger.warning("watchdog not installed; falling back to pure polling mode.")
            return None

        wakeup = self._wakeup_event
        watched_names = {p.name.lower() for p in self._states}

        class _Handler(FileSystemEventHandler):
            def on_modified(self, event: Any) -> None:
                if Path(event.src_path).name.lower() in watched_names:
                    wakeup.set()

            def on_created(self, event: Any) -> None:
                if Path(event.src_path).name.lower() in watched_names:
                    wakeup.set()

            def on_moved(self, event: Any) -> None:
                dest = getattr(event, "dest_path", "")
                if (
                    Path(event.src_path).name.lower() in watched_names
                    or (dest and Path(dest).name.lower() in watched_names)
                ):
                    wakeup.set()

        observer = Observer()
        handler = _Handler()
        watched_dirs: set[Path] = set()
        for path in self._states:
            parent = path.parent
            parent.mkdir(parents=True, exist_ok=True)
            if parent not in watched_dirs:
                observer.schedule(handler, str(parent), recursive=False)
                watched_dirs.add(parent)
        observer.start()
        return observer


def read_replay_events(
    eve_path: Path | str,
    honeypot_path: Path | str | None = None,
) -> list[tuple[str, dict[str, Any]]]:
    """Load and chronologically sort eve.json (and optional honeypot log) for offline replay."""
    items: list[tuple[str, dict[str, Any]]] = []
    sources: list[tuple[str, Path]] = [("suricata", Path(eve_path))]
    if honeypot_path is not None and Path(honeypot_path).exists():
        sources.append(("honeypot", Path(honeypot_path)))

    for source_hint, file_path in sources:
        if not file_path.exists():
            raise FileNotFoundError(f"Replay input file not found: {file_path}")
        with file_path.open("r", encoding="utf-8", errors="replace") as handle:
            for line_no, raw_line in enumerate(handle, start=1):
                stripped = raw_line.strip()
                if not stripped:
                    continue
                try:
                    parsed = json.loads(stripped)
                except json.JSONDecodeError:
                    logger.warning(
                        "Malformed JSON in %s line %d; skipping.", file_path.name, line_no
                    )
                    continue
                if isinstance(parsed, dict):
                    items.append((source_hint, parsed))

    def _sort_key(pair: tuple[str, dict[str, Any]]) -> float:
        raw_ts = pair[1].get("timestamp")
        try:
            return parse_utc_timestamp(raw_ts).timestamp()
        except ValueError:
            return time.time()

    items.sort(key=_sort_key)
    return items
