"""Unit tests for Phase 0 core models, MITRE ATT&CK catalog, logging, and YAML config."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import pytest

from core.config import ConfigError, load_allowlist, load_settings
from core.logging_utils import redact_sensitive_text
from core.mitre import (
    MITRE_TACTICS,
    MITRE_TECHNIQUES,
    SID_MITRE_MAP,
    is_valid_technique_id,
    resolve_mitre,
)
from core.models import Severity, format_utc_iso, parse_utc_timestamp

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_parse_and_format_utc_timestamps() -> None:
    dt_suricata = parse_utc_timestamp("2026-12-01T22:10:18.123456+0000")
    assert dt_suricata == datetime(2026, 12, 1, 22, 10, 18, 123456, tzinfo=timezone.utc)
    assert format_utc_iso(dt_suricata) == "2026-12-01T22:10:18.123456Z"

    dt_offset = parse_utc_timestamp("2026-12-01T22:10:18+05:30")
    assert dt_offset.tzinfo == timezone.utc
    assert dt_offset.hour == 16 and dt_offset.minute == 40

    with pytest.raises(ValueError):
        parse_utc_timestamp("not-a-timestamp")


def test_severity_mapping_from_suricata() -> None:
    assert Severity.from_suricata(1) is Severity.HIGH
    assert Severity.from_suricata(2) is Severity.MEDIUM
    assert Severity.from_suricata(3) is Severity.LOW
    assert Severity.from_suricata("CRITICAL") is Severity.CRITICAL
    assert Severity.CRITICAL.rank > Severity.HIGH.rank > Severity.LOW.rank


def test_mitre_catalog_integrity() -> None:
    for tech_id, (tech_name, tactic_id) in MITRE_TECHNIQUES.items():
        assert is_valid_technique_id(tech_id)
        assert tech_name
        assert tactic_id in MITRE_TACTICS

    for sid, tech_id in SID_MITRE_MAP.items():
        assert sid >= 1000001
        assert tech_id in MITRE_TECHNIQUES


def test_resolve_mitre_from_suricata_metadata_and_sid() -> None:
    tag = resolve_mitre(
        metadata={
            "mitre_technique_id": ["T1046"],
            "mitre_tactic_id": ["TA0007"],
        }
    )
    assert tag.technique_id == "T1046"
    assert tag.technique_name == "Network Service Discovery"
    assert tag.tactic_name == "Discovery"
    assert tag.reference_url == "https://attack.mitre.org/techniques/T1046/"

    sid_tag = resolve_mitre(sid=1000009)
    assert sid_tag.technique_id == "T1071.004"
    assert sid_tag.tactic_name == "Command and Control"


def test_logging_redacts_secrets() -> None:
    masked = redact_sensitive_text("POST payload username=admin&password=SuperSecret123&token=abc")
    assert "SuperSecret123" not in masked
    assert "abc" not in masked
    assert "username=admin" in masked


def test_load_default_settings_and_allowlist() -> None:
    settings = load_settings(root_dir=PROJECT_ROOT)
    assert settings.lab_only is True
    assert settings.response.dry_run is True
    assert settings.honeypot.bind_host == "127.0.0.1"
    assert settings.ml_anomaly.contamination == pytest.approx(0.02)

    allowlist = load_allowlist(settings.response.allowlist_path)
    assert "127.0.0.0/8" in allowlist.protected_cidrs


def test_config_rejects_unsafe_honeypot_bind_and_bad_contamination(tmp_path: Path) -> None:
    bad_yaml = tmp_path / "bad_settings.yaml"
    bad_yaml.write_text(
        "project:\n  lab_only: true\nhoneypot:\n  bind_host: 8.8.8.8\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="loopback or private LAN"):
        load_settings(settings_path=bad_yaml, root_dir=tmp_path)

    wildcard_yaml = tmp_path / "wildcard.yaml"
    wildcard_yaml.write_text(
        "honeypot:\n  bind_host: 0.0.0.0\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="wildcard"):
        load_settings(settings_path=wildcard_yaml, root_dir=tmp_path)

    bad_ml_yaml = tmp_path / "bad_ml.yaml"
    bad_ml_yaml.write_text(
        "ml_anomaly:\n  contamination: 0.9\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="contamination"):
        load_settings(settings_path=bad_ml_yaml, root_dir=tmp_path)
