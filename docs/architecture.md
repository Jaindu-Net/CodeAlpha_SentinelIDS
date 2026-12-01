# SentinelIDS Architecture, Correlation Rules & MITRE ATT&CK Mapping

## 1. End-to-End Pipeline

```mermaid
flowchart LR
    NET["Lab Traffic (Npcap / PCAP Replay)"] --> SUR["Suricata Engine (local.rules)"]
    SUR -->|"eve.json"| TAIL["MultiFileTailer (watchdog + rotation safe)"]
    HP["Local Defensive Honeypot (Fake SSH / HTTP)"] -->|"honeypot_events.jsonl"| TAIL
    TAIL --> NORM["EventNormalizer + MITRE Enricher"]
    NORM -->|"Alerts & Telemetry"| CORR["CorrelationEngine (Event-Time Rolling Windows)"]
    NORM -->|"Flow & Protocol Events"| ML["ML Anomaly Layer (Isolation Forest)"]
    ML -->|"Outlier Alerts"| CORR
    NORM --> DB[("SQLite Forensic Store (WAL)")]
    CORR -->|"Escalated Alerts"| DB
    CORR --> RESP["ResponseEngine (Allowlist + Dry-Run Default)"]
    RESP -->|"1. Sync Audit First"| AUDIT[("response_audit.jsonl + SQLite")]
    RESP -->|"2. Log / Toast / Quarantine"| FW["Windows Defender Firewall"]
    KILL["Kill Switch (revert_all.ps1 / .py)"] -->|"Reverts Active Session Rules"| FW
    DB --> DASH["Streamlit SOC Dashboard (Live + Replay + Timeline)"]
```

---

## 2. Suricata Detection Rules & Verified ATT&CK Tags (`rules/local.rules`)

| SID | Rule Summary | Mechanism | MITRE Technique (Verified) | Tactic |
|---|---|---|---|---|
| `1000001` | ICMP Sweep Detection | `itype:8`, `threshold count 5 / 10s` (above 4-ping Windows baseline) | `T1018` Remote System Discovery | Discovery (`TA0007`) |
| `1000002` | TCP SYN Port Scan | `flags:S,CE`, `threshold count 15 / 10s` | `T1046` Network Service Discovery *(formerly Network Service Scanning)* | Discovery (`TA0007`) |
| `1000003`–`1000006` | SSH / RDP / FTP Brute Force | `detection_filter count 5 / 30s` (conn rate + FTP `PASS`/`530`) | `T1110.001` Brute Force: Password Guessing | Credential Access (`TA0006`) |
| `1000007` | Scanner HTTP User-Agent | `http.user_agent` PCRE (`nmap`, `nikto`, `sqlmap`, `SentinelScanner`, etc.) | `T1595` Active Scanning | Reconnaissance (`TA0043`) |
| `1000008` | Plaintext Credentials in HTTP POST | `http.method:POST` + `http.request_body` credential parameter match | `T1040` Network Sniffing *(cleartext wire exposure; see note below)* | Credential Access (`TA0006`) |
| `1000009` | Test Malicious C2 Domain DNS | `dns.query` matching RFC-reserved `.invalid` test domain | `T1071.004` Application Layer Protocol: DNS | Command and Control (`TA0011`) |
| `1000010`–`1000011` | High Connection / UDP Flood Volume | TCP SYN `100 / 5s` & UDP `150 / 5s` thresholds | `T1498.001` Direct Network Flood | Impact (`TA0040`) |
| `1000012` | **Custom Rule**: HTTP Path Traversal & Sensitive File Probe | `http.uri` matching `../`, `%2e%2e`, `/.env`, `/.git/config`, `/etc/passwd` | `T1190` Exploit Public-Facing Application | Initial Access (`TA0001`) |

### Rule 5 (`T1040`) & Rule 8 (`T1190`) Design Justifications
- **Rule 5 (`T1040` vs `T1552`)**: MITRE ATT&CK Enterprise does not define a standalone "cleartext credential transmission" technique (covered by CWE-319). `T1552.001` explicitly models credentials stored in *files on disk*, whereas **`T1040` (Network Sniffing)** explicitly covers harvesting unencrypted authentication material transmitted in plaintext over HTTP.
- **Rule 8 (`T1190`)**: Complements reconnaissance/credential rules with an **Initial Access** (`TA0001`) signature that works safely against local HTTP servers and the fake HTTP admin honeypot without needing external targets.

---

## 3. Multi-Stage Correlation Rules (`correlation/engine.py`)

All correlation windows operate strictly on **parsed event timestamps** (not wall-clock `now`), guaranteeing identical output across live capture and offline `suricata -r` PCAP replay. Duplicate triggers for the same `(rule_id, src_ip)` are suppressed for `60s` (`cooldown_seconds`).

| Rule ID | Title | Signals Combined | Window | Output Severity & Confidence | Why Confidence Is Higher |
|---|---|---|---|---|---|
| `CORR-001` | Likely Active Intrusion Attempt | Recon/Discovery (`T1018`, `T1046`, `T1595`) from `X` → Credential Access (`T1110`, `T1040`) from `X` | `60s` | `HIGH` (85) · `T1110` | Shows transition from target/port discovery into active authentication probing. |
| `CORR-002` | Confirmed Hostile Reconnaissance | Local Honeypot Hit (`is_honeypot=True`) from `X` + Real-Host Suricata Alert from `X` | `120s` | `CRITICAL` (95) · `T1595` | No legitimate traffic ever contacts decoy ports; combining deception + real probing eliminates scanner false alarms. |
| `CORR-003` | Post-Probe C2 or Credential Staging | Prior Scan/Brute/Exploit/Honeypot from `X` → Malicious DNS (`T1071.004`) or Plaintext Creds (`T1040`) | `180s` | `HIGH` (85) · `T1071.004` / `T1040` | Connects initial probing to subsequent C2 resolution or credential exposure. |
| `CORR-004` | Behavioral Anomaly + Weak Signal | ML Outlier (`IsolationForest`) for `X` + `>= 3` unique ports or low/medium Suricata alert | `90s` | `HIGH` (80) · `T1046` | Corroborates statistical traffic outliers with concrete network telemetry. |
| `CORR-005` | Confirmed Volumetric Flood Attack | Volumetric DoS alert (`T1498.001`) from `X` + ML traffic-rate outlier for `X` | `30s` | `CRITICAL` (90) · `T1498.001` | Confirms packet-threshold flood with multivariate traffic anomaly scoring. |

---

## 4. Forensic Schema (`storage/schema.sql`)

SQLite runs in **WAL mode** (`PRAGMA journal_mode=WAL; busy_timeout=5000`) with 5 core tables (`scan_sessions`, `raw_alerts`, `correlated_alerts`, `responses_taken`, `honeypot_hits`), an immutable `response_audit_log`, and `VIEW unified_timeline` for chronological SOC reconstruction.
