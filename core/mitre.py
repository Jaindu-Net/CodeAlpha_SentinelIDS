"""Verified MITRE ATT&CK Enterprise matrix catalog and metadata resolution."""

from __future__ import annotations

import re
from typing import Any

from core.models import MitreTag

TECHNIQUE_ID_PATTERN = re.compile(r"^T\d{4}(?:\.\d{3})?$")

TACTIC_MATRIX_ORDER: tuple[str, ...] = (
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
)

MITRE_TACTICS: dict[str, str] = {
    "TA0043": "Reconnaissance",
    "TA0042": "Resource Development",
    "TA0001": "Initial Access",
    "TA0002": "Execution",
    "TA0003": "Persistence",
    "TA0004": "Privilege Escalation",
    "TA0005": "Defense Evasion",
    "TA0006": "Credential Access",
    "TA0007": "Discovery",
    "TA0008": "Lateral Movement",
    "TA0009": "Collection",
    "TA0011": "Command and Control",
    "TA0010": "Exfiltration",
    "TA0040": "Impact",
}

TACTIC_NAME_TO_ID: dict[str, str] = {name.lower(): tid for tid, name in MITRE_TACTICS.items()}

# Verified against MITRE ATT&CK Enterprise matrix (attack.mitre.org).
MITRE_TECHNIQUES: dict[str, tuple[str, str]] = {
    "T1018": ("Remote System Discovery", "TA0007"),
    "T1021": ("Remote Services", "TA0008"),
    "T1021.002": ("Remote Services: SMB/Windows Admin Shares", "TA0008"),
    "T1040": ("Network Sniffing", "TA0006"),
    "T1046": ("Network Service Discovery", "TA0007"),
    "T1048.003": ("Exfiltration Over Unencrypted Non-C2 Protocol", "TA0010"),
    "T1059": ("Command and Scripting Interpreter", "TA0002"),
    "T1059.001": ("Command and Scripting Interpreter: PowerShell", "TA0002"),
    "T1071": ("Application Layer Protocol", "TA0011"),
    "T1071.001": ("Application Layer Protocol: Web Protocols", "TA0011"),
    "T1071.004": ("Application Layer Protocol: DNS", "TA0011"),
    "T1110": ("Brute Force", "TA0006"),
    "T1110.001": ("Brute Force: Password Guessing", "TA0006"),
    "T1190": ("Exploit Public-Facing Application", "TA0001"),
    "T1498": ("Network Denial of Service", "TA0040"),
    "T1498.001": ("Network Denial of Service: Direct Network Flood", "TA0040"),
    "T1498.002": ("Network Denial of Service: Reflection Amplification", "TA0040"),
    "T1552": ("Unsecured Credentials", "TA0006"),
    "T1552.001": ("Unsecured Credentials: Credentials In Files", "TA0006"),
    "T1595": ("Active Scanning", "TA0043"),
    "T1595.001": ("Active Scanning: Scanning IP Blocks", "TA0043"),
    "T1595.002": ("Active Scanning: Vulnerability Scanning", "TA0043"),
    "T1595.003": ("Active Scanning: Wordlist Scanning", "TA0043"),
}

# Fallback mapping from custom SentinelIDS local.rules SIDs to MITRE Technique IDs.
SID_MITRE_MAP: dict[int, str] = {
    1000001: "T1018",
    1000002: "T1046",
    1000003: "T1110.001",
    1000004: "T1110.001",
    1000005: "T1110.001",
    1000006: "T1110.001",
    1000007: "T1595",
    1000008: "T1040",
    1000009: "T1071.004",
    1000010: "T1498.001",
    1000011: "T1498.001",
    1000012: "T1190",
}

DEFAULT_UNCLASSIFIED_TAG = MitreTag(
    tactic_id="TA0043",
    tactic_name="Reconnaissance",
    technique_id="T1595",
    technique_name="Active Scanning",
    reference_url="https://attack.mitre.org/techniques/T1595/",
)


def is_valid_technique_id(technique_id: str) -> bool:
    """Check whether a string matches MITRE ATT&CK technique ID format."""
    return bool(TECHNIQUE_ID_PATTERN.match(technique_id.strip().upper()))


def technique_url(technique_id: str) -> str:
    """Return the canonical attack.mitre.org URL for a technique or sub-technique ID."""
    normalized = technique_id.strip().upper()
    if not is_valid_technique_id(normalized):
        return ""
    return f"https://attack.mitre.org/techniques/{normalized.replace('.', '/')}/"


def _first_metadata_value(metadata: dict[str, Any] | None, key: str) -> str | None:
    """Extract first normalized string value from Suricata list-or-scalar metadata."""
    if not metadata or key not in metadata:
        return None
    raw = metadata[key]
    if isinstance(raw, (list, tuple)):
        return str(raw[0]).strip() if raw else None
    if raw is None:
        return None
    return str(raw).strip()


def resolve_mitre(
    technique_id: str | None = None,
    tactic_id: str | None = None,
    metadata: dict[str, Any] | None = None,
    sid: int | None = None,
) -> MitreTag:
    """Resolve and enrich a complete MitreTag from direct IDs, Suricata metadata, or SID."""
    raw_tech = (
        technique_id
        or _first_metadata_value(metadata, "mitre_technique_id")
        or (SID_MITRE_MAP.get(sid) if sid is not None else None)
    )
    raw_tactic_id = tactic_id or _first_metadata_value(metadata, "mitre_tactic_id")
    raw_tactic_name = _first_metadata_value(metadata, "mitre_tactic_name")
    raw_tech_name = _first_metadata_value(metadata, "mitre_technique_name")

    if raw_tech:
        norm_tech = raw_tech.strip().upper()
        lookup = MITRE_TECHNIQUES.get(norm_tech)
        if lookup is None and "." in norm_tech:
            parent_tech = norm_tech.split(".", maxsplit=1)[0]
            lookup = MITRE_TECHNIQUES.get(parent_tech)

        if lookup is not None:
            catalog_tech_name, catalog_tactic_id = lookup
            resolved_tactic_id = (raw_tactic_id or catalog_tactic_id).strip().upper()
            resolved_tactic_name = MITRE_TACTICS.get(
                resolved_tactic_id,
                raw_tactic_name or MITRE_TACTICS.get(catalog_tactic_id, "Discovery"),
            )
            return MitreTag(
                tactic_id=resolved_tactic_id,
                tactic_name=resolved_tactic_name,
                technique_id=norm_tech,
                technique_name=raw_tech_name or catalog_tech_name,
                reference_url=technique_url(norm_tech),
            )

        if is_valid_technique_id(norm_tech):
            resolved_tactic_id = _resolve_tactic_id(raw_tactic_id, raw_tactic_name)
            return MitreTag(
                tactic_id=resolved_tactic_id,
                tactic_name=MITRE_TACTICS.get(
                    resolved_tactic_id, raw_tactic_name or "Reconnaissance"
                ),
                technique_id=norm_tech,
                technique_name=raw_tech_name or norm_tech,
                reference_url=technique_url(norm_tech),
            )

    if raw_tactic_id or raw_tactic_name:
        resolved_tactic_id = _resolve_tactic_id(raw_tactic_id, raw_tactic_name)
        return MitreTag(
            tactic_id=resolved_tactic_id,
            tactic_name=MITRE_TACTICS.get(resolved_tactic_id, raw_tactic_name or "Reconnaissance"),
            technique_id=DEFAULT_UNCLASSIFIED_TAG.technique_id,
            technique_name=raw_tech_name or DEFAULT_UNCLASSIFIED_TAG.technique_name,
            reference_url=DEFAULT_UNCLASSIFIED_TAG.reference_url,
        )

    return DEFAULT_UNCLASSIFIED_TAG


def _resolve_tactic_id(tactic_id: str | None, tactic_name: str | None) -> str:
    """Normalize a MITRE tactic ID from explicit ID or tactic name."""
    if tactic_id:
        candidate = tactic_id.strip().upper()
        if candidate in MITRE_TACTICS:
            return candidate
    if tactic_name:
        mapped = TACTIC_NAME_TO_ID.get(tactic_name.strip().lower())
        if mapped:
            return mapped
    return "TA0043"
