"""Tests for eve.json tailer, replay determinism, and event normalizer."""

from __future__ import annotations

import json
from pathlib import Path

from core.models import EventSource, Severity
from correlation.eve_tailer import MultiFileTailer, read_replay_events
from correlation.normalizer import is_alert_event, normalize_raw_record

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def test_tailer_handles_partial_lines_malformed_json_and_rotation(tmp_path: Path) -> None:
    eve_file = tmp_path / "eve.json"
    tailer = MultiFileTailer({eve_file: "suricata"}, poll_interval_seconds=0.05)

    # Write partial JSON line without trailing newline.
    part1 = '{"timestamp":"2026-12-01T12:00:00+0000","event_type":"alert","src_ip":"10.0.0.5",'
    eve_file.write_text(part1, encoding="utf-8")
    assert tailer.poll_once() == []

    # Complete the line + add a malformed line + add a valid flow line.
    part2 = (
        '"dest_ip":"10.0.0.1","proto":"TCP",'
        '"alert":{"signature_id":1000002,"severity":2,"signature":"Scan"}}\n'
        "{broken json line\n"
        '{"timestamp":"2026-12-01T12:00:01+0000","event_type":"flow",'
        '"src_ip":"10.0.0.5","dest_ip":"10.0.0.1","dest_port":443,"proto":"TCP"}\n'
    )
    with eve_file.open("a", encoding="utf-8") as handle:
        handle.write(part2)

    batch = tailer.poll_once()
    assert len(batch) == 2
    assert batch[0][1]["event_type"] == "alert"
    assert batch[1][1]["event_type"] == "flow"

    # Simulate truncation/rotation to smaller file size.
    eve_file.write_text(
        json.dumps(
            {
                "timestamp": "2026-12-01T12:05:00+0000",
                "event_type": "alert",
                "src_ip": "10.0.0.6",
                "dest_ip": "10.0.0.1",
                "proto": "ICMP",
                "alert": {"signature_id": 1000001, "severity": 2, "signature": "ICMP Sweep"},
            }
        )
        + "\n",
        encoding="utf-8",
    )
    rotated = tailer.poll_once()
    assert len(rotated) == 1
    assert rotated[0][1]["src_ip"] == "10.0.0.6"


def test_normalizer_and_replay_loader() -> None:
    records = read_replay_events(FIXTURES / "sample_eve.jsonl")
    assert len(records) == 3

    normalized = [normalize_raw_record(src, raw) for src, raw in records]
    assert all(item is not None for item in normalized)
    first = normalized[0]
    assert first is not None
    assert first.source is EventSource.SURICATA
    assert first.severity is Severity.MEDIUM
    assert first.mitre.technique_id == "T1046"
    assert is_alert_event(first) is True
