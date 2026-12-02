# SentinelIDS

> Multi-Stage Intrusion Detection, MITRE ATT&CK Mapping, ML Anomaly Scoring &
> Auditable SOC Response (Windows 10/11)

![Python][badge-python]
![Platform][badge-platform]
![Engine][badge-suricata]
![Modes][badge-modes]
[![Tests][badge-tests]](#automated-tests)
[![License][badge-license]](LICENSE)

**SentinelIDS** is a modular host and network defensive security console and CLI
pipeline. Going beyond isolated signature alerts, it tails live Suricata
`eve.json` telemetry (or replays saved `.pcap` captures), captures unauthorized
local probes via embedded SSH/HTTP decoy honeypots, correlates independent weak
signals across rolling **event-time** windows, enriches every incident with
**MITRE ATT&CK** Enterprise tactics and techniques, scores flow windows with a
supplementary **Isolation Forest** detector, and routes escalations through an
**auditable, dry-run-by-default automated response engine** backed by WAL-mode
SQLite forensics and an instant emergency kill switch.

---

## Quick Navigation

- [Overview and Core Features](#overview-and-core-features)
- [Installation and Setup](#installation-and-setup)
- [Dual-Mode Usage Guide](#dual-mode-usage-guide)
  - [Enterprise SOC Web Dashboard](#enterprise-soc-web-dashboard)
  - [Headless CLI Operations](#headless-cli-operations)
- [Command-Line Reference](#command-line-reference)
- [Runtime Outputs and Privacy](#runtime-outputs-and-privacy)
- [Architecture and Project Layout](#architecture-and-project-layout)
- [Detection Rules and ML Layer](#detection-rules-and-ml-layer)
- [Automated Tests](#automated-tests)
- [Limitations and Detection Gaps](#limitations-and-detection-gaps)
- [Technology Stack](#technology-stack)
- [Legal and Ethical Use](#legal-and-ethical-use)
- [License and Acknowledgments](#license-and-acknowledgments)

---

## Overview and Core Features

> [!IMPORTANT]
> **Authorized Lab Use & Dry-Run Default:** SentinelIDS enforces
> `lab_only: true`, ships with `response.dry_run: true` (simulating firewall
> actions without modifying Windows Defender Firewall unless explicitly
> overridden in supervised lab tests), and verifies that simulation scripts
> target only loopback (`127.0.0.1`) or private RFC1918 hosts you own.

### Key Features

- **Dual-Mode Operation (SOC Dashboard + Headless CLI):**
  - **Enterprise SOC Web Dashboard (`dashboard/app.py`):** Localhost Streamlit +
    Plotly obsidian console (`127.0.0.1:8501`) with a persistent
    Session/IP/Severity Filter Bar, aligned KPI tiles, 7 investigation tabs,
    MITRE ATT&CK coverage heatmap, forensic timeline, and formula-safe CSV
    export.
  - **Unified Pipeline CLI (`sentinel.py`):** Headless `run` (`--mode live` /
    `--mode replay`), `honeypot`, `train-ml`, and emergency `revert` commands
    paired with PowerShell automation scripts.
- **12 Custom Suricata Detection Rules (`rules/local.rules`):** Signatures for
  ICMP sweeps (`T1018`), SYN port scans (`T1046`), SSH/RDP/FTP credential
  bursts (`T1110.001`), scanner User-Agents (`T1595`), cleartext HTTP POST
  credentials (`T1040`), `.invalid` C2 DNS (`T1071.004`), TCP/UDP DoS bursts
  (`T1498.001`), and HTTP traversal/`.env` probes (`T1190`).
- **Event-Time Multi-Stage Correlation (`correlation/engine.py`):** Chains
  weak alerts, ML outliers, and honeypot hits across rolling **parsed
  event-time windows** (`CORR-001`–`CORR-005`) with 60s cooldown deduplication
  for parity between live capture and PCAP replay.
- **Supplementary ML Anomaly Layer (`ml_anomaly/`):** Scikit-learn
  `StandardScaler` + `IsolationForest` trained over 7 per-host 10s flow features
  with shuffled holdout FPR reporting and attribution heuristics.
- **Local Deception Honeypot (`honeypot/`):** Bounded-concurrency `asyncio` fake
  SSH banner (`TCP 2222`) and fake HTTP `/admin` portal (`TCP 8088`) bound to
  loopback or local private interfaces, feeding `CORR-002` escalations.
- **Auditable Response & Kill Switch (`response/`):** Tiered actions
  (`log_only` → `notify` → `quarantine`), fail-closed allowlist (loopback,
  local NICs, default gateway, DNS resolvers, trusted CIDRs), pre-execution
  synchronous `os.fsync` JSONL + SQLite audit writes, TTL auto-expiry reaper,
  and one-command `revert_all` firewall cleanup.

---

## Installation and Setup

> [!TIP]
> **Admin vs. Standard PowerShell:** Run offline PCAP replay, Streamlit SOC
> Dashboard, ML training, and `pytest` in a standard PowerShell terminal. Run
> **PowerShell as Administrator** when capturing live traffic via Npcap or
> testing live Windows Defender Firewall quarantine rules.

### 1. Prerequisites

- **Python 3.11+:** Tested on 64-bit Windows 10/11 with Python `3.13.13`.
- **Npcap:** Install from [npcap.com](https://npcap.com/) with **Install Npcap
  in WinPcap API-compatible Mode** and **Support loopback traffic** checked (see
  [docs/windows_suricata_setup.md](docs/windows_suricata_setup.md)).
- **Suricata Windows MSI:** Tested on **Suricata `8.0.8` 64-bit MSI** from
  [suricata.io/download](https://suricata.io/download/).

### 2. Clone and Install Dependencies

```powershell
git clone https://github.com/Jaindu-Net/CodeAlpha_SentinelIDS.git
cd CodeAlpha_SentinelIDS
powershell -ExecutionPolicy Bypass -File scripts\setup_venv.ps1
```

Or create `.venv` manually:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

> [!NOTE]
> If PowerShell blocks script activation, run
> `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once and retry.

### 3. Verify Environment and Validate Rules

```powershell
powershell -ExecutionPolicy Bypass -File scripts\start_suricata.ps1 -Mode test
powershell -ExecutionPolicy Bypass -File scripts\check_environment.ps1
```

Confirm `[PASS] Npcap Service Status`, `[PASS] Suricata Binary`, and
`[PASS] suricata -T configuration valid.` appear before live capture.

---

## Dual-Mode Usage Guide

Both interfaces share the same SQLite forensic store
(`data/sentinel_forensics.db`), audit logs, and correlation pipeline.

### Enterprise SOC Web Dashboard

Launch the Streamlit SOC console directly in PowerShell:

```powershell
.\.venv\Scripts\streamlit.exe run dashboard\app.py
```

If prompted for an onboarding email on first run, press **Enter** to skip
(`gatherUsageStats = false` is configured in
[.streamlit/config.toml](.streamlit/config.toml)). Open
`http://127.0.0.1:8501` in your browser.

#### Offline PCAP Replay and Walkthrough (No Admin)

Verified end-to-end against `tests\fixtures\sample_attack.pcap` (159 packets
triggering all 8 rule groups):

```powershell
# 1. Replay PCAP through Suricata to generate logs\eve.json
powershell -ExecutionPolicy Bypass -File scripts\start_suricata.ps1 `
  -Mode replay -PcapPath tests\fixtures\sample_attack.pcap

# 2. Ingest eve.json into SQLite (normalization, correlation, dry-run audit)
.\.venv\Scripts\python.exe sentinel.py run --mode replay --eve logs\eve.json

# 3. Open the SOC Dashboard
.\.venv\Scripts\streamlit.exe run dashboard\app.py
```

#### Live Lab Capture and Kill Switch (Admin PowerShell)

Follow the live presentation runbook in
[docs/demo_script.md](docs/demo_script.md):

```powershell
# Terminal 1 (Admin): Live Suricata capture on VMware / LAN adapter IP
powershell -ExecutionPolicy Bypass -File scripts\start_suricata.ps1 `
  -Mode live -Interface "192.168.182.1"

# Terminal 2: Start SentinelIDS pipeline + honeypot + Dashboard
powershell -ExecutionPolicy Bypass -File scripts\start_sentinel.ps1

# Terminal 3: Run safe multi-stage lab attack chain against localhost or VM
.\.venv\Scripts\python.exe scripts\simulate_attacks.py `
  correlation-chain --target 127.0.0.1

# Emergency Kill Switch: Revert all session and firewall rules cleanly
powershell -ExecutionPolicy Bypass -File scripts\revert_all.ps1 `
  -AllSessions -LiveSweep
```

#### Dashboard Workspace Reference

| UI Area / Tab | Capabilities & Telemetry Displayed |
| --- | --- |
| **Command Header & Filter Bar** | Persistent `Session Scope`, `Filter Source IP`, `Severity Filter`, `Auto-Refresh`, and `Refresh` bar synced across KPIs & charts |
| **KPI Strip (5 Cards)** | `Raw & ML Alerts`, `Escalations`, `Honeypot Hits`, `Responses`, and `ATT&CK Coverage` |
| **Command Overview** | `Alert Severity Posture` donut, stacked `Top Offending Source IPs`, `MITRE ATT&CK Tactic Breakdown`, and top 3 incident cards |
| **Live Alert Feed** | Full searchable alert table (`Suricata` + `ML Anomaly`) and Excel formula-safe CSV export (`sentinel_alerts.csv`) |
| **MITRE ATT&CK Matrix** | Tactic breakdown bar + `Tactic x Technique Coverage Matrix` heatmap + technique hit breakdown table |
| **Correlations** | Escalated multi-stage incident cards (`CORR-001`–`CORR-005`) with confidence bar, evidence IDs, and ATT&CK tags |
| **Honeypot Traps** | Decoy SSH `2222` & HTTP `8088` interaction log with byte counts and redacted payload previews |
| **Response & Audit** | Filtered `responses_taken` table alongside the immutable `response_audit.jsonl` append-only trail |
| **Forensic Timeline** | ISO-8601 UTC window query plotting all event stages across `unified_timeline` |
| **Sidebar (`<<` / `>>` Toggle)** | `Response Guard`, `ML Heuristic Layer` (holdout FPR / training hint), and `Sensor Pipeline` posture cards |

---

### Headless CLI Operations

SentinelIDS operates natively without launching a browser UI. Telemetry writes
directly to `logs/*.jsonl` and `data/sentinel_forensics.db`.

#### Offline Replay, Honeypot, and ML Training

```powershell
# Replay eve.json + optional honeypot JSONL into SQLite
.\.venv\Scripts\python.exe sentinel.py run --mode replay `
  --eve logs\eve.json --honeypot-log logs\honeypot_events.jsonl

# Run standalone local fake SSH (2222) and fake HTTP /admin (8088) honeypot
.\.venv\Scripts\python.exe sentinel.py honeypot

# Generate benign baseline HTTP traffic while Suricata runs, then train ML
.\.venv\Scripts\python.exe scripts\sim_traffic_baseline.py --duration 120
.\.venv\Scripts\python.exe sentinel.py train-ml --eve logs\eve.json
```

#### Live Pipeline and Safe Lab Simulations

```powershell
# Start live correlation + honeypot + audit response from current log EOF
.\.venv\Scripts\python.exe sentinel.py run --mode live --from-end

# Live mode allowing firewall blocks ONLY when settings dry_run is false
.\.venv\Scripts\python.exe sentinel.py run --mode live --enable-active-response

# Trigger all 8 rule groups or slow-scan gap test (loopback / RFC1918 only)
.\.venv\Scripts\python.exe scripts\simulate_attacks.py `
  all-rules --target 127.0.0.1
.\.venv\Scripts\python.exe scripts\simulate_attacks.py `
  slow-scan --target 127.0.0.1 --delay 6.0

# CLI Emergency Kill Switch
.\.venv\Scripts\python.exe sentinel.py revert --all-sessions --live
```

---

## Command-Line Reference

### Core Orchestrator Subcommands

| Command / Flag | Default | Description |
| --- | --- | --- |
| `--settings <path>` | `config/settings.yaml` | Path to YAML configuration file |
| `run --mode` | `live` | Pipeline execution mode (`live` or `replay`) |
| `run --eve <path>` | `config` `eve_log_path` | Path to Suricata `eve.json` (used in `replay`) |
| `run --honeypot-log <path>` | `None` | Optional `honeypot_events.jsonl` to merge during `replay` |
| `run --no-honeypot` | `False` | Disable embedded SSH/HTTP honeypot during `live` runs |
| `run --from-end` | `False` | Tail `eve.json` and honeypot logs from current EOF |
| `run --enable-active-response` | `False` | Permit live Windows Firewall rules if `dry_run` is `false` |
| `honeypot` | — | Run standalone local SSH (`2222`) & HTTP (`8088`) decoy server |
| `train-ml --eve <path>` | Required | Train `StandardScaler + IsolationForest` from baseline `eve.json` |
| `revert --all-sessions` | `False` | Revert un-reverted quarantines across all sessions |
| `revert --live` | `False` | Execute live `Remove-NetFirewallRule` cleanup |

### PowerShell and Simulator Scripts

| Script | Parameters | Purpose |
| --- | --- | --- |
| `scripts\setup_venv.ps1` | `-PythonExe`, `-UpgradePip` | Create `.venv` and install `requirements.txt` |
| `scripts\check_environment.ps1` | `-SuricataExe`, `-SuricataConfig` | Audit Admin rights, Python, Npcap, Suricata `-T`, interfaces |
| `scripts\start_suricata.ps1` | `-Mode (live\|replay\|test)`, `-Interface`, `-PcapPath` | Render `config/suricata.yaml` and launch Suricata |
| `scripts\start_sentinel.ps1` | `-NoHoneypot`, `-EnableActiveResponse`, `-DashboardPort` | Launch Streamlit UI alongside `sentinel.py run --mode live` |
| `scripts\revert_all.ps1` | `-SessionId`, `-AllSessions`, `-LiveSweep` | Emergency Kill Switch calling `response.revert_all` + sweep |
| `scripts\simulate_attacks.py` | `scenario`, `--target`, `--delay` | Safe lab traffic generator (12 scenarios, private IPs only) |

---

## Runtime Outputs and Privacy

Generated runtime files remain excluded from Git tracking via
[.gitignore](.gitignore):

- `config/suricata.yaml`: Rendered locally by `start_suricata.ps1` from
  `config/suricata.yaml.template` (**gitignored**).
- `logs/eve.json`, `logs/fast.log`, `logs/suricata.log`, `logs/stats.log`:
  Suricata captures and engine logs (**gitignored**).
- `logs/honeypot_events.jsonl`: Captured decoy interactions with sensitive keys
  (`password=`, `secret=`, `token=`) masked in `payload_preview`
  (**gitignored**).
- `logs/response_audit.jsonl`: Append-only `os.fsync` pre-execution intent,
  execution outcome, and reversion trail (**gitignored**).
- `data/sentinel_forensics.db`: SQLite WAL forensic database (`-wal`, `-shm`,
  `-journal` excluded via **gitignored** `data/` and `*.db*`).
- `ml_anomaly/models/*.joblib`, `*.pkl`, `baseline_metrics.json`: Trained local
  Isolation Forest models and baseline statistics (**gitignored**).

> [!NOTE]
> Operational logs pass through `RedactingFormatter`
> ([core/logging_utils.py](core/logging_utils.py)), YAML loaders strictly reject
> quoted `"false"` overrides and unsafe `firewall_rule_group` values
> ([core/config.py](core/config.py)), and dashboard CSV exports neutralize Excel
> formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`).

---

## Architecture and Project Layout

```mermaid
flowchart LR
    NET["Lab Traffic (Npcap / PCAP)"] --> SUR["Suricata 8 (local.rules)"]
    SUR -->|"eve.json"| TAIL["MultiFileTailer"]
    HP["Local Honeypot (2222 / 8088)"] -->|"honeypot_events.jsonl"| TAIL
    TAIL --> NORM["EventNormalizer + MITRE"]
    NORM --> CORR["CorrelationEngine (Event-Time Windows)"]
    NORM --> ML["ML Anomaly Layer (Isolation Forest)"]
    ML --> CORR
    NORM --> DB[("SQLite Forensic Store (WAL)")]
    CORR --> DB
    CORR --> RESP["ResponseEngine (Allowlist + Dry-Run Default)"]
    RESP -->|"1. Sync Audit First"| AUDIT[("response_audit.jsonl + SQLite")]
    RESP -->|"2. Log / Toast / Quarantine"| FW["Windows Defender Firewall"]
    KILL["Kill Switch (revert_all.ps1 / .py)"] --> FW
    DB --> DASH["Streamlit SOC Dashboard"]
```

| Path | Responsibility |
| --- | --- |
| [sentinel.py](sentinel.py) | Unified CLI orchestrator (`SentinelPipeline`, `run_live`, `run_replay`, `honeypot`, `train-ml`, `revert`) |
| [core/models.py](core/models.py) | Canonical frozen dataclasses, UTC helpers, verified MITRE catalog ([core/mitre.py](core/mitre.py)), YAML loader ([core/config.py](core/config.py)) |
| [rules/local.rules](rules/local.rules) | 12 custom Suricata rules (`1000001`–`1000012`) embedding MITRE tactic/technique metadata |
| [storage/repository.py](storage/repository.py) | WAL-mode SQLite schema ([storage/schema.sql](storage/schema.sql): 5 tables + immutable audit table + `unified_timeline`) |
| [correlation/engine.py](correlation/engine.py) | Partial-line tailer ([eve_tailer.py](correlation/eve_tailer.py)), [normalizer.py](correlation/normalizer.py), `HostWindowStore`, and `CORR-001`–`CORR-005` |
| [ml_anomaly/detector.py](ml_anomaly/detector.py) | 10s host [feature_extractor.py](ml_anomaly/feature_extractor.py), shuffled holdout [trainer.py](ml_anomaly/trainer.py), and `AnomalyDetector` |
| [honeypot/server.py](honeypot/server.py) | Asyncio decoy SSH ([fake_ssh.py](honeypot/fake_ssh.py)) and HTTP `/admin` ([fake_http.py](honeypot/fake_http.py)) |
| [response/engine.py](response/engine.py) | Fail-closed [allowlist.py](response/allowlist.py), [audit.py](response/audit.py), [firewall.py](response/firewall.py), [notifier.py](response/notifier.py), and [revert_all.py](response/revert_all.py) |
| [dashboard/app.py](dashboard/app.py) | Streamlit SOC console ([charts.py](dashboard/charts.py), [queries.py](dashboard/queries.py), [theme.py](dashboard/theme.py)) |
| [scripts/simulate_attacks.py](scripts/simulate_attacks.py) | Setup, environment check, Suricata runner, sentinel launcher, kill switch, and safe lab simulators |
| [config/settings.yaml](config/settings.yaml) | Settings, [allowlist.yaml](config/allowlist.yaml), `suricata.yaml.template`, and capture notes |
| [tests/test_audit_fixes.py](tests/test_audit_fixes.py) | 35 unit, integration, honeypot, AppTest, and regression tests + synthetic PCAP/EVE fixtures |
| [docs/architecture.md](docs/architecture.md) | [windows_suricata_setup.md](docs/windows_suricata_setup.md), [ml_methodology.md](docs/ml_methodology.md), [limitations_and_gaps.md](docs/limitations_and_gaps.md), [demo_script.md](docs/demo_script.md) |

---

## Detection Rules and ML Layer

### Suricata Signature Rules

| SID | Rule Summary | Mechanism | MITRE Technique | Tactic |
| --- | --- | --- | --- | --- |
| `1000001` | ICMP Sweep Detection | `itype:8`, `threshold count 5 / 10s` (above 4-ping Windows baseline) | `T1018` Remote System Discovery | Discovery (`TA0007`) |
| `1000002` | TCP SYN Port Scan | `flags:S,CE`, `threshold count 15 / 10s` | `T1046` Network Service Discovery | Discovery (`TA0007`) |
| `1000003`–`1000006` | SSH / RDP / FTP Brute Force | `detection_filter count 5 / 30s` + FTP `PASS`/`530` *(tracks attacker IP)* | `T1110.001` Password Guessing | Credential Access (`TA0006`) |
| `1000007` | Scanner HTTP User-Agent | `http.user_agent` PCRE (`sqlmap`, `nikto`, `nmap`, `SentinelScanner`, etc.) | `T1595` Active Scanning | Reconnaissance (`TA0043`) |
| `1000008` | Plaintext HTTP POST Credentials | `http.method:POST` + `http.request_body` password/token match | `T1040` Network Sniffing | Credential Access (`TA0006`) |
| `1000009` | Test Malicious C2 DNS | `dns.query` matching RFC-reserved `.invalid` lab domain | `T1071.004` DNS C2 | Command and Control (`TA0011`) |
| `1000010`–`1000011` | High SYN / UDP Flood Volume | TCP SYN `100 / 5s` & UDP `150 / 5s` thresholds | `T1498.001` Direct Network Flood | Impact (`TA0040`) |
| `1000012` | **Custom Rule:** Traversal / Secret Probe | `http.uri` matching `../`, `%2e%2e`, `/.env`, `/.git/config`, `/etc/passwd` | `T1190` Exploit Public-Facing App | Initial Access (`TA0001`) |

### Multi-Stage Correlation Rules

| Rule ID | Title | Signals Combined | Window | Output Tier (Confidence) |
| --- | --- | --- | --- | --- |
| `CORR-001` | Likely Active Intrusion Attempt | Recon (`T1018` / `T1046` / `T1595`) → Credential Access (`T1110` / `T1040`) | `60s` | `HIGH` (`85%`) · `T1110` |
| `CORR-002` | Confirmed Hostile Reconnaissance | Local Honeypot Hit (`is_honeypot=True`) + Real-Host Suricata Alert | `120s` | `CRITICAL` (`95%`) · `T1595` |
| `CORR-003` | Post-Probe C2 or Credential Staging | Prior Probe/Brute/Exploit/Honeypot → Malicious DNS (`T1071.004`) / `T1040` | `180s` | `HIGH` (`85%`) · `T1071.004` / `T1040` |
| `CORR-004` | Behavioral Anomaly + Weak Signal | ML Outlier (`IsolationForest`) + `>= 3` unique ports or weak Suricata alert | `90s` | `HIGH` (`80%`) · `T1046` |
| `CORR-005` | Confirmed Volumetric Flood Attack | Volumetric DoS alert (`T1498.001`) + ML traffic-rate outlier | `30s` | `CRITICAL` (`90%`) · `T1498.001` |

### Supplementary ML Anomaly Layer

> [!IMPORTANT]
> The `IsolationForest` layer is strictly a **supplementary behavioral
> heuristic**, not a replacement for deterministic Suricata rules.

- **7 Per-Host Features (10s Event-Time Windows, `min_packets_per_window=3`):**
  `packets_per_sec`, `bytes_per_sec`, `unique_dest_ports`, `unique_dest_ips`,
  `flows_per_sec`, `avg_bytes_per_packet`, and `unestablished_flow_ratio`.
- **Synthetic Benchmark:** Verified in
  [tests/test_ml_anomaly.py](tests/test_ml_anomaly.py) across 40 benign 10s
  windows (`contamination=0.03`, `n_estimators=150`), holdout validation FPR
  measured `<= 15%` while flagging an injected 10-port unestablished probe
  window (`192.168.56.99`) below Suricata's 15-port signature threshold
  (`CORR-004` candidate).

---

## Automated Tests

All **35 automated tests** (`pytest`) pass across config safety, MITRE lookup,
tailer rotation, SQLite WAL timelines, correlation rules, ML scoring, async
honeypot handling, allowlist/kill-switch guarantees, Streamlit `AppTest` UI, and
regression checks:

```powershell
# Run full pytest suite offline using fixtures and mocked firewall runners
.\.venv\Scripts\python.exe -m pytest -v

# Check cyclomatic complexity, style rules, and Suricata syntax
flake8 --max-complexity=12 --max-line-length=100 `
  core storage correlation ml_anomaly honeypot `
  response dashboard sentinel.py scripts tests
powershell -ExecutionPolicy Bypass -File scripts\start_suricata.ps1 -Mode test
```

> [!WARNING]
> Live Windows Defender Firewall `New-NetFirewallRule` and
> `Remove-NetFirewallRule` calls are mocked in
> `tests/test_response_allowlist.py` so automated tests never modify host
> firewall state. Live Suricata NIC capture requires Admin PowerShell and
> Npcap installed.

---

## Limitations and Detection Gaps

Detailed notes live in
[docs/limitations_and_gaps.md](docs/limitations_and_gaps.md):

1. **Slow-Scan Evasion (`slow-scan`):** Probing 1 TCP port every 6–10 seconds
   stays below Suricata's `15 SYNs / 10s` threshold (`sid:1000002`) and can fall
   under `min_packets_per_window=3` within 10s ML buckets.
2. **Encrypted Protocol Visibility:** Post-handshake SSH/RDP authentication
   relies on connection-rate heuristics, and TLS/HTTPS hides URIs, headers, and
   POST credentials without authorized TLS inspection.
3. **Windows Loopback Crash (`Suricata 8.0.8`):** Live capture on
   `\Device\NPF_Loopback` (`DLT_NULL`) triggers an `msvcrt.dll` (`0xc0000005`)
   access violation in Suricata `8.0.8` on Windows 11. Live multi-host capture
   uses VMware/LAN adapters (e.g., `192.168.182.1`), while single-machine tests
   use offline PCAP replay (`-Mode replay`).
4. **Windows Loopback Firewall Bypass:** Pure `127.0.0.1` loopback IPC skips
   standard `New-NetFirewallRule -RemoteAddress` filters (and `127.0.0.1` is
   hard-allowlisted), so live packet-drop quarantine requires a VM or LAN peer.
5. **Flow Emission Lag & Workstation Noise:** `event_type: "flow"` emits on
   flow closure or timeout, and noisy dev updates require a clean 10–15 minute
   baseline for ML calibration.

---

## Technology Stack

![Python][badge-python]
![Suricata][badge-suricata]
![Streamlit][badge-streamlit]
![Plotly][badge-plotly]
![scikit-learn][badge-sklearn]
![SQLite][badge-sqlite]
![pytest][badge-pytest]

| Component | Technology |
| --- | --- |
| **Packet Inspection & Rules** | Suricata `8.0.8` MSI + Npcap + custom `local.rules` with MITRE metadata |
| **Core Runtime & Orchestration** | Python `3.11+` (`3.13`), `watchdog`, PyYAML |
| **Forensic Storage** | SQLite (WAL mode, parameterized queries, `unified_timeline` SQL view) |
| **ML Behavioral Anomaly Layer** | `scikit-learn` (`StandardScaler` + `IsolationForest`), `NumPy`, `Pandas`, `joblib` |
| **Deception Listeners** | Python `asyncio` bounded SSH (`2222`) & HTTP `/admin` (`8088`) servers |
| **Automated Response & Audit** | Windows Defender Firewall (`NetSecurity` PowerShell), `winotify`, synchronous `os.fsync` JSONL + SQLite |
| **SOC Dashboard** | Streamlit (`@st.fragment` non-blocking refresh) + Plotly + Obsidian CSS theme |
| **Testing & Quality** | `pytest`, `pytest-asyncio`, Streamlit `AppTest`, `flake8` |

---

## Legal and Ethical Use

- Operate **SentinelIDS** strictly on loopback (`127.0.0.1`), personal lab VMs,
  or networks you own or hold explicit written permission to monitor.
- Simulation scripts (`scripts/simulate_attacks.py` and
  `scripts/sim_traffic_baseline.py`) hard-block non-loopback/non-RFC1918 IPs.
- Keep `response.dry_run: true` unless intentionally testing supervised
  quarantine rules against an isolated lab VM, and verify rollback anytime via
  `scripts\revert_all.ps1 -AllSessions -LiveSweep`.

---

## License and Acknowledgments

- **License:** MIT License — see [LICENSE](LICENSE) for full terms.
- **Program:** CodeAlpha Cyber Security Internship (`CodeAlpha_SentinelIDS`).
- **Open-Source Ecosystem:** Suricata, Npcap, Streamlit, Plotly, scikit-learn,
  Watchdog, NumPy, Pandas, PyYAML, winotify, and pytest.

---

**Developed by Jaindu De Zoysa** —
*CodeAlpha Cyber Security Internship (Task 04)*

[badge-python]: https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat&logo=python&logoColor=white
[badge-platform]: https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6?style=flat
[badge-suricata]: https://img.shields.io/badge/Engine-Suricata%208.0.8-EF4444?style=flat
[badge-modes]: https://img.shields.io/badge/Modes-SOC%20Web%20%2B%20CLI-0891B2?style=flat
[badge-tests]: https://img.shields.io/badge/Tests-35%20Passing-10B981?style=flat
[badge-license]: https://img.shields.io/badge/License-MIT-D97706?style=flat
[badge-streamlit]: https://img.shields.io/badge/Streamlit-SOC%20UI-FF4B4B?style=flat&logo=streamlit&logoColor=white
[badge-plotly]: https://img.shields.io/badge/Plotly-Charts-3F4F75?style=flat&logo=plotly&logoColor=white
[badge-sklearn]: https://img.shields.io/badge/scikit--learn-IsolationForest-F7931E?style=flat&logo=scikitlearn&logoColor=white
[badge-sqlite]: https://img.shields.io/badge/SQLite-WAL%20Forensics-003B57?style=flat&logo=sqlite&logoColor=white
[badge-pytest]: https://img.shields.io/badge/pytest-35%20Tests-0A9EDC?style=flat&logo=pytest&logoColor=white
