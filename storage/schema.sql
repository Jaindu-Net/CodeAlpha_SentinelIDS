-- SentinelIDS Forensic SQLite Schema

CREATE TABLE IF NOT EXISTS scan_sessions (
    session_id TEXT PRIMARY KEY,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    mode TEXT NOT NULL CHECK (mode IN ('live', 'replay')),
    interface_or_pcap TEXT NOT NULL,
    suricata_version TEXT NOT NULL DEFAULT '',
    dry_run INTEGER NOT NULL DEFAULT 1,
    notes TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS raw_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    session_id TEXT NOT NULL REFERENCES scan_sessions(session_id) ON DELETE CASCADE,
    timestamp TEXT NOT NULL,
    source TEXT NOT NULL,
    event_type TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    src_port INTEGER,
    dest_ip TEXT NOT NULL,
    dest_port INTEGER,
    proto TEXT NOT NULL,
    signature_id INTEGER,
    signature TEXT NOT NULL,
    severity TEXT NOT NULL,
    mitre_tactic_id TEXT NOT NULL,
    mitre_tactic_name TEXT NOT NULL,
    mitre_technique_id TEXT NOT NULL,
    mitre_technique_name TEXT NOT NULL,
    raw_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS correlated_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_uuid TEXT NOT NULL UNIQUE,
    session_id TEXT NOT NULL REFERENCES scan_sessions(session_id) ON DELETE CASCADE,
    timestamp TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence_score INTEGER NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    evidence_event_ids_json TEXT NOT NULL,
    mitre_tactic_id TEXT NOT NULL,
    mitre_tactic_name TEXT NOT NULL,
    mitre_technique_id TEXT NOT NULL,
    mitre_technique_name TEXT NOT NULL,
    summary_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS responses_taken (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_uuid TEXT NOT NULL UNIQUE,
    session_id TEXT NOT NULL REFERENCES scan_sessions(session_id) ON DELETE CASCADE,
    timestamp TEXT NOT NULL,
    trigger_type TEXT NOT NULL,
    trigger_id TEXT NOT NULL,
    target_ip TEXT NOT NULL,
    action TEXT NOT NULL,
    tier TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    actor TEXT NOT NULL,
    dry_run INTEGER NOT NULL,
    status TEXT NOT NULL,
    expires_at TEXT,
    reverted_at TEXT,
    revert_actor TEXT,
    details_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS honeypot_hits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hit_id TEXT NOT NULL UNIQUE,
    session_id TEXT NOT NULL REFERENCES scan_sessions(session_id) ON DELETE CASCADE,
    timestamp TEXT NOT NULL,
    service TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    src_port INTEGER NOT NULL,
    dest_port INTEGER NOT NULL,
    payload_preview TEXT NOT NULL,
    bytes_received INTEGER NOT NULL,
    mitre_tactic_id TEXT NOT NULL,
    mitre_tactic_name TEXT NOT NULL,
    mitre_technique_id TEXT NOT NULL,
    mitre_technique_name TEXT NOT NULL,
    raw_json TEXT NOT NULL
);

-- Immutable append-only SQLite audit log (rows are never updated or deleted).
CREATE TABLE IF NOT EXISTS response_audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_uuid TEXT NOT NULL,
    session_id TEXT NOT NULL REFERENCES scan_sessions(session_id) ON DELETE CASCADE,
    timestamp TEXT NOT NULL,
    target_ip TEXT NOT NULL,
    action TEXT NOT NULL,
    actor TEXT NOT NULL,
    dry_run INTEGER NOT NULL,
    status TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    details_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_raw_alerts_session_ts ON raw_alerts(session_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_raw_alerts_src_ts ON raw_alerts(src_ip, timestamp);
CREATE INDEX IF NOT EXISTS idx_corr_alerts_session_ts ON correlated_alerts(session_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_corr_alerts_src_ts ON correlated_alerts(src_ip, timestamp);
CREATE INDEX IF NOT EXISTS idx_responses_session_ts ON responses_taken(session_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_responses_status_exp ON responses_taken(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_honeypot_session_ts ON honeypot_hits(session_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_honeypot_src_ts ON honeypot_hits(src_ip, timestamp);
CREATE INDEX IF NOT EXISTS idx_audit_log_session_ts ON response_audit_log(session_id, timestamp);

CREATE VIEW IF NOT EXISTS unified_timeline AS
SELECT
    timestamp,
    session_id,
    CASE WHEN source = 'ml_anomaly' THEN 'ml_anomaly' ELSE 'raw_alert' END AS event_category,
    severity,
    src_ip,
    signature AS title,
    mitre_tactic_id,
    mitre_tactic_name,
    mitre_technique_id,
    mitre_technique_name,
    event_id AS record_id
FROM raw_alerts
UNION ALL
SELECT
    timestamp,
    session_id,
    'correlated_alert' AS event_category,
    severity,
    src_ip,
    title,
    mitre_tactic_id,
    mitre_tactic_name,
    mitre_technique_id,
    mitre_technique_name,
    alert_uuid AS record_id
FROM correlated_alerts
UNION ALL
SELECT
    timestamp,
    session_id,
    'honeypot_hit' AS event_category,
    'HIGH' AS severity,
    src_ip,
    'Honeypot probe on ' || service || ' port ' || CAST(dest_port AS TEXT) AS title,
    mitre_tactic_id,
    mitre_tactic_name,
    mitre_technique_id,
    mitre_technique_name,
    hit_id AS record_id
FROM honeypot_hits
UNION ALL
SELECT
    timestamp,
    session_id,
    'response_action' AS event_category,
    tier AS severity,
    target_ip AS src_ip,
    action || ' (' || status || ') on ' || target_ip AS title,
    '' AS mitre_tactic_id,
    '' AS mitre_tactic_name,
    '' AS mitre_technique_id,
    '' AS mitre_technique_name,
    audit_uuid AS record_id
FROM responses_taken;
