"""Static validation tests for rules/local.rules SIDs and MITRE ATT&CK metadata."""

from __future__ import annotations

from pathlib import Path
import re

from core.mitre import MITRE_TACTICS, MITRE_TECHNIQUES, SID_MITRE_MAP, is_valid_technique_id

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RULES_PATH = PROJECT_ROOT / "rules" / "local.rules"

RULE_LINE_RE = re.compile(r"^alert\s+\w+\s+.+\((.+)\)\s*$")
SID_RE = re.compile(r"\bsid\s*:\s*(\d+)\s*;")
TECH_RE = re.compile(r"\bmitre_technique_id\s+(T\d{4}(?:\.\d{3})?)")
TACTIC_RE = re.compile(r"\bmitre_tactic_id\s+(TA\d{4})")


def _load_active_rules() -> list[str]:
    lines = RULES_PATH.read_text(encoding="utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.strip().startswith("#")]


def test_local_rules_exist_and_have_required_count() -> None:
    rules = _load_active_rules()
    assert len(rules) >= 8


def test_every_rule_has_unique_sid_and_valid_mitre_tags() -> None:
    rules = _load_active_rules()
    seen_sids: set[int] = set()

    for rule_line in rules:
        match = RULE_LINE_RE.match(rule_line)
        assert match is not None, f"Malformed Suricata rule syntax: {rule_line}"
        options = match.group(1)

        sid_match = SID_RE.search(options)
        assert sid_match is not None, f"Missing sid in rule: {rule_line}"
        sid = int(sid_match.group(1))
        assert sid >= 1000001
        assert sid not in seen_sids, f"Duplicate SID {sid}"
        seen_sids.add(sid)

        tech_match = TECH_RE.search(options)
        tactic_match = TACTIC_RE.search(options)
        assert tech_match is not None, f"Missing mitre_technique_id in SID {sid}"
        assert tactic_match is not None, f"Missing mitre_tactic_id in SID {sid}"

        tech_id = tech_match.group(1)
        tactic_id = tactic_match.group(1)
        assert is_valid_technique_id(tech_id)
        assert tech_id in MITRE_TECHNIQUES, f"Unverified technique {tech_id} in SID {sid}"
        assert tactic_id in MITRE_TACTICS, f"Unknown tactic {tactic_id} in SID {sid}"
        assert MITRE_TECHNIQUES[tech_id][1] == tactic_id
        assert SID_MITRE_MAP.get(sid) == tech_id


def test_required_rule_techniques_present() -> None:
    content = RULES_PATH.read_text(encoding="utf-8")
    expected_techs = (
        "T1018",
        "T1046",
        "T1110.001",
        "T1595",
        "T1040",
        "T1071.004",
        "T1498.001",
        "T1190",
    )
    for expected in expected_techs:
        assert expected in content
    assert "detection_filter:" in content
    assert "threshold:" in content
