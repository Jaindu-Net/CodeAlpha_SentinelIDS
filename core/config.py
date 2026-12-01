"""Typed YAML configuration loader with lab-safety validation."""

from __future__ import annotations

from dataclasses import dataclass, field
import ipaddress
from pathlib import Path
import re
from typing import Any

_SAFE_RULE_GROUP_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class ConfigError(ValueError):
    """Raised when SentinelIDS configuration files are missing or violate safety bounds."""


@dataclass(frozen=True, slots=True)
class SuricataConfig:
    executable: str
    config_path: Path
    eve_log_path: Path
    interface: str
    home_net: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class IngestionConfig:
    poll_interval_seconds: float
    honeypot_log_path: Path


@dataclass(frozen=True, slots=True)
class CorrelationConfig:
    max_window_seconds: int
    cooldown_seconds: int
    corr_001_window_seconds: int
    corr_002_window_seconds: int
    corr_003_window_seconds: int
    corr_004_window_seconds: int
    corr_004_min_unique_ports: int
    corr_005_window_seconds: int


@dataclass(frozen=True, slots=True)
class MLAnomalyConfig:
    enabled: bool
    window_seconds: int
    min_packets_per_window: int
    contamination: float
    n_estimators: int
    random_state: int
    model_path: Path
    metrics_path: Path


@dataclass(frozen=True, slots=True)
class HoneypotConfig:
    enabled: bool
    bind_host: str
    ssh_port: int
    http_port: int
    connection_timeout_seconds: float
    ssh_max_bytes: int
    http_max_bytes: int


@dataclass(frozen=True, slots=True)
class ResponseConfig:
    dry_run: bool
    quarantine_ttl_minutes: int
    audit_log_path: Path
    firewall_rule_group: str
    notifications_enabled: bool
    allowlist_path: Path


@dataclass(frozen=True, slots=True)
class StorageConfig:
    db_path: Path
    busy_timeout_ms: int


@dataclass(frozen=True, slots=True)
class DashboardConfig:
    refresh_interval_seconds: int
    default_timeline_hours: int


@dataclass(frozen=True, slots=True)
class AllowlistConfig:
    protected_cidrs: tuple[str, ...] = field(default_factory=tuple)
    trusted_hosts: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True, slots=True)
class SentinelSettings:
    project_name: str
    lab_only: bool
    root_dir: Path
    suricata: SuricataConfig
    ingestion: IngestionConfig
    correlation: CorrelationConfig
    ml_anomaly: MLAnomalyConfig
    honeypot: HoneypotConfig
    response: ResponseConfig
    storage: StorageConfig
    dashboard: DashboardConfig


def _read_yaml_mapping(path: Path) -> dict[str, Any]:
    """Load a YAML mapping safely using PyYAML."""
    if not path.exists():
        raise ConfigError(f"Configuration file not found: {path}")

    try:
        import yaml
    except ImportError as exc:
        raise ConfigError(
            "PyYAML is required to load SentinelIDS YAML configuration files. "
            "Install dependencies via requirements.txt."
        ) from exc

    with path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)

    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ConfigError(f"Expected top-level YAML mapping in {path}")
    return data


def _resolve_path(root_dir: Path, raw_path: str) -> Path:
    """Resolve a path relative to project root if not already absolute."""
    candidate = Path(raw_path)
    return candidate if candidate.is_absolute() else (root_dir / candidate).resolve()


def _validate_local_bind_host(bind_host: str) -> str:
    """Ensure the defensive honeypot binds strictly to loopback or a local RFC1918 IP."""
    try:
        ip_obj = ipaddress.ip_address(bind_host.strip())
    except ValueError as exc:
        raise ConfigError(f"Invalid honeypot bind_host IP: {bind_host!r}") from exc

    if ip_obj.is_unspecified:
        raise ConfigError(
            "Refusing wildcard honeypot bind_host (0.0.0.0/::); "
            "specify 127.0.0.1 or an explicit local lab interface IP."
        )
    if not (ip_obj.is_loopback or ip_obj.is_private):
        raise ConfigError(
            f"Safety violation: honeypot bind_host {bind_host} must be loopback or private LAN."
        )
    return str(ip_obj)


def _validate_port(port: int, name: str) -> int:
    if not (1 <= port <= 65535):
        raise ConfigError(f"{name} must be between 1 and 65535, got {port}")
    return port


def _validate_cidr_list(entries: list[Any], field_name: str) -> tuple[str, ...]:
    validated: list[str] = []
    for item in entries:
        text = str(item).strip()
        if not text:
            continue
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise ConfigError(f"Invalid IP/CIDR entry in {field_name}: {text!r}") from exc
        validated.append(str(network))
    return tuple(validated)


def _parse_bool(raw_val: Any, field_name: str, default: bool) -> bool:
    """Strictly parse YAML booleans without coercing string 'false' to True."""
    if raw_val is None:
        return default
    if isinstance(raw_val, bool):
        return raw_val
    if isinstance(raw_val, (int, float)) and raw_val in (0, 1):
        return bool(raw_val)
    if isinstance(raw_val, str):
        lowered = raw_val.strip().lower()
        if lowered in ("true", "yes", "on", "1"):
            return True
        if lowered in ("false", "no", "off", "0"):
            return False
    raise ConfigError(f"Invalid boolean for {field_name}: {raw_val!r}")


def _validate_rule_group(raw_val: Any) -> str:
    """Validate Windows Firewall rule group name to prevent shell injection."""
    group = str(raw_val if raw_val is not None else "SentinelIDS").strip()
    if not _SAFE_RULE_GROUP_RE.match(group):
        raise ConfigError(
            "response.firewall_rule_group must match ^[A-Za-z0-9_-]{1,64}$ "
            f"(got {raw_val!r})"
        )
    return group


def load_settings(
    settings_path: Path | str | None = None,
    root_dir: Path | str | None = None,
) -> SentinelSettings:
    """Load and validate SentinelIDS settings from YAML."""
    resolved_root = (
        Path(root_dir).resolve()
        if root_dir is not None
        else Path(__file__).resolve().parent.parent
    )
    resolved_settings = (
        Path(settings_path).resolve()
        if settings_path is not None
        else resolved_root / "config" / "settings.yaml"
    )

    raw = _read_yaml_mapping(resolved_settings)
    project_raw = raw.get("project", {})
    suricata_raw = raw.get("suricata", {})
    ingestion_raw = raw.get("ingestion", {})
    corr_raw = raw.get("correlation", {})
    corr_rules_raw = corr_raw.get("rules", {})
    ml_raw = raw.get("ml_anomaly", {})
    hp_raw = raw.get("honeypot", {})
    resp_raw = raw.get("response", {})
    storage_raw = raw.get("storage", {})
    dash_raw = raw.get("dashboard", {})

    lab_only = _parse_bool(project_raw.get("lab_only"), "project.lab_only", True)
    if not lab_only:
        raise ConfigError("Safety violation: project.lab_only must remain true.")

    max_window = int(corr_raw.get("max_window_seconds", 300))
    if max_window < 30:
        raise ConfigError("correlation.max_window_seconds must be >= 30")

    contamination = float(ml_raw.get("contamination", 0.02))
    if not (0.0 < contamination < 0.5):
        raise ConfigError("ml_anomaly.contamination must be strictly between 0.0 and 0.5")

    min_packets = int(ml_raw.get("min_packets_per_window", 3))
    if min_packets < 1:
        raise ConfigError("ml_anomaly.min_packets_per_window must be >= 1")

    ttl_minutes = int(resp_raw.get("quarantine_ttl_minutes", 15))
    if ttl_minutes < 1:
        raise ConfigError("response.quarantine_ttl_minutes must be >= 1")

    poll_interval = float(ingestion_raw.get("poll_interval_seconds", 0.25))
    if poll_interval <= 0:
        raise ConfigError("ingestion.poll_interval_seconds must be > 0")

    ssh_port = _validate_port(int(hp_raw.get("ssh_port", 2222)), "honeypot.ssh_port")
    http_port = _validate_port(int(hp_raw.get("http_port", 8088)), "honeypot.http_port")
    if ssh_port == http_port:
        raise ConfigError("honeypot.ssh_port and honeypot.http_port must be distinct")

    return SentinelSettings(
        project_name=str(project_raw.get("name", "SentinelIDS")),
        lab_only=lab_only,
        root_dir=resolved_root,
        suricata=SuricataConfig(
            executable=str(
                suricata_raw.get("executable", r"C:\Program Files\Suricata\suricata.exe")
            ),
            config_path=_resolve_path(
                resolved_root,
                str(suricata_raw.get("config_path", "config/suricata.yaml")),
            ),
            eve_log_path=_resolve_path(
                resolved_root,
                str(suricata_raw.get("eve_log_path", "logs/eve.json")),
            ),
            interface=str(suricata_raw.get("interface", "192.168.182.1")),
            home_net=tuple(str(x) for x in suricata_raw.get("home_net", ["127.0.0.1/32"])),
        ),
        ingestion=IngestionConfig(
            poll_interval_seconds=poll_interval,
            honeypot_log_path=_resolve_path(
                resolved_root,
                str(ingestion_raw.get("honeypot_log_path", "logs/honeypot_events.jsonl")),
            ),
        ),
        correlation=CorrelationConfig(
            max_window_seconds=max_window,
            cooldown_seconds=max(1, int(corr_raw.get("cooldown_seconds", 60))),
            corr_001_window_seconds=int(corr_rules_raw.get("corr_001_window_seconds", 60)),
            corr_002_window_seconds=int(corr_rules_raw.get("corr_002_window_seconds", 120)),
            corr_003_window_seconds=int(corr_rules_raw.get("corr_003_window_seconds", 180)),
            corr_004_window_seconds=int(corr_rules_raw.get("corr_004_window_seconds", 90)),
            corr_004_min_unique_ports=int(corr_rules_raw.get("corr_004_min_unique_ports", 3)),
            corr_005_window_seconds=int(corr_rules_raw.get("corr_005_window_seconds", 30)),
        ),
        ml_anomaly=MLAnomalyConfig(
            enabled=_parse_bool(ml_raw.get("enabled"), "ml_anomaly.enabled", True),
            window_seconds=max(1, int(ml_raw.get("window_seconds", 10))),
            min_packets_per_window=min_packets,
            contamination=contamination,
            n_estimators=max(10, int(ml_raw.get("n_estimators", 200))),
            random_state=int(ml_raw.get("random_state", 42)),
            model_path=_resolve_path(
                resolved_root,
                str(ml_raw.get("model_path", "ml_anomaly/models/iforest_pipeline.joblib")),
            ),
            metrics_path=_resolve_path(
                resolved_root,
                str(ml_raw.get("metrics_path", "ml_anomaly/models/baseline_metrics.json")),
            ),
        ),
        honeypot=HoneypotConfig(
            enabled=_parse_bool(hp_raw.get("enabled"), "honeypot.enabled", True),
            bind_host=_validate_local_bind_host(str(hp_raw.get("bind_host", "127.0.0.1"))),
            ssh_port=ssh_port,
            http_port=http_port,
            connection_timeout_seconds=float(hp_raw.get("connection_timeout_seconds", 5.0)),
            ssh_max_bytes=max(64, int(hp_raw.get("ssh_max_bytes", 1024))),
            http_max_bytes=max(128, int(hp_raw.get("http_max_bytes", 4096))),
        ),
        response=ResponseConfig(
            dry_run=_parse_bool(resp_raw.get("dry_run"), "response.dry_run", True),
            quarantine_ttl_minutes=ttl_minutes,
            audit_log_path=_resolve_path(
                resolved_root,
                str(resp_raw.get("audit_log_path", "logs/response_audit.jsonl")),
            ),
            firewall_rule_group=_validate_rule_group(resp_raw.get("firewall_rule_group")),
            notifications_enabled=_parse_bool(
                resp_raw.get("notifications_enabled"), "response.notifications_enabled", True
            ),
            allowlist_path=_resolve_path(
                resolved_root,
                str(resp_raw.get("allowlist_path", "config/allowlist.yaml")),
            ),
        ),
        storage=StorageConfig(
            db_path=_resolve_path(
                resolved_root,
                str(storage_raw.get("db_path", "data/sentinel_forensics.db")),
            ),
            busy_timeout_ms=max(500, int(storage_raw.get("busy_timeout_ms", 5000))),
        ),
        dashboard=DashboardConfig(
            refresh_interval_seconds=max(1, int(dash_raw.get("refresh_interval_seconds", 3))),
            default_timeline_hours=max(1, int(dash_raw.get("default_timeline_hours", 24))),
        ),
    )


def load_allowlist(allowlist_path: Path | str) -> AllowlistConfig:
    """Load and validate user-configured trusted lab IPs and CIDRs."""
    raw = _read_yaml_mapping(Path(allowlist_path))
    protected_raw = raw.get("protected_cidrs", []) or []
    trusted_raw = raw.get("trusted_hosts", []) or []

    if not isinstance(protected_raw, list) or not isinstance(trusted_raw, list):
        raise ConfigError("allowlist.yaml protected_cidrs and trusted_hosts must be YAML lists")

    return AllowlistConfig(
        protected_cidrs=_validate_cidr_list(protected_raw, "protected_cidrs"),
        trusted_hosts=_validate_cidr_list(trusted_raw, "trusted_hosts"),
    )
