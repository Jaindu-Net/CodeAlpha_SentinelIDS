# SentinelIDS

**Multi-Stage Intrusion Detection, MITRE ATT&CK Mapping, Isolation Forest Anomaly Detection, Local Deception Honeypot & Auditable Response System (Windows 10/11 + Suricata 8 + Python 3.11+)**

SentinelIDS is a modular host/network defensive security console and CLI pipeline for Windows 10/11. Going beyond isolated signature alerts, it tails live Suricata `eve.json` telemetry (or replays saved `.pcap` captures), captures unauthorized local probes via embedded SSH/HTTP decoy honeypots, correlates independent weak signals across rolling **event-time** windows, enriches every incident with **MITRE ATT&CK** Enterprise tactics/techniques, scores flow windows through a supplementary **Isolation Forest** detector, and routes escalations through an **auditable, dry-run-by-default automated response engine** backed by WAL-mode SQLite forensics and an instant emergency kill switch.

---

## Quick Navigation

- [Overview & Core Features](#overview--core-features)
- [Installation & Setup (Windows 10/11)](#installation--setup-windows-1011)
- [How to Use SentinelIDS (Dual Mode Guide)](#how-to-use-sentinelids-dual-mode-guide)
  - [Mode 1: Enterprise SOC Web Dashboard](#mode-1-enterprise-soc-web-dashboard)
  - [Mode 2: Headless CLI Operations](#mode-2-headless-cli-operations)
- [Full Command-Line Reference](#full-command-line-reference)
- [Runtime Outputs, Security & Privacy](#runtime-outputs-security--privacy)
- [Architecture & Project Layout](#architecture--project-layout)
- [Detection Rules, Correlation & ML Layer](#detection-rules-correlation--ml-layer)
- [Running Automated Tests](#running-automated-tests)
- [Limitations & Detection Gaps](#limitations--detection-gaps)
- [Technology Stack](#technology-stack)
- [Legal & Ethical Use](#legal--ethical-use)
- [License & Acknowledgments](#license--acknowledgments)

---

## Overview & Core Features

> [!IMPORTANT]
> **Authorized Lab Use & Dry-Run Safety Default:** SentinelIDS enforces `lab_only: true`, ships with `response.dry_run: true` (simulating firewall actions safely without modifying Windows Firewall rules unless explicitly overridden in supervised lab runs), and validates that attack simulation scripts target strictly loopback (`127.0.0.1`) or private RFC1918 lab hosts you own or have written permission to test.

### Key Features

- **Dual-Mode Operation (SOC Dashboard + Headless CLI):**
  - **Enterprise SOC Web Dashboard (`dashboard/app.py`):** Localhost Streamlit + Plotly obsidian console (`127.0.0.1:8501`) with a persistent Session/IP/Severity Filter Bar, aligned KPI tiles, 7 interactive investigation tabs, MITRE ATT&CK coverage heatmap, forensic timeline swimlane, and Excel-safe CSV export.
  - **Unified Pipeline CLI (`sentinel.py`):** Headless `run` (`--mode live` / `--mode replay`), `honeypot`, `train-ml`, and emergency `revert` subcommands paired with PowerShell orchestration scripts.
- **12 Custom Suricata Detection Rules (`rules/local.rules`):** Signatures covering ICMP sweeps (`T1018`), SYN port scans (`T1046`), SSH/RDP/FTP credential bursts (`T1110.001`), scanner User-Agents (`T1595`), cleartext HTTP POST credentials (`T1040`), `.invalid` C2 DNS queries (`T1071.004`), TCP/UDP DoS bursts (`T1498.001`), and HTTP traversal/`.env` probes (`T1190`).
- **Event-Time Multi-Stage Correlation (`correlation/engine.py`):** Chains low/medium alerts, ML outliers, and honeypot hits across rolling **parsed event-time windows** (`CORR-001`–`CORR-005`) with 60s cooldown deduplication for parity between live capture and offline PCAP replay.
- **Supplementary ML Anomaly Layer (`ml_anomaly/`):** Scikit-learn `StandardScaler` + `IsolationForest` trained over 7 per-host 10-second flow features with shuffled holdout validation FPR reporting and attribution heuristics.
- **Low-Interaction Local Deception Honeypot (`honeypot/`):** Bounded-concurrency `asyncio` fake SSH banner (`TCP 2222`) and fake HTTP `/admin` login portal (`TCP 8088`) bound strictly to loopback/private interfaces, feeding high-confidence `CORR-002` escalations.
- **Auditable Automated Response & Kill Switch (`response/`):** Tiered actions (`log_only` → `notify` → `quarantine`), non-overridable fail-closed allowlist (loopback, local NICs, default gateway, DNS resolvers, and trusted CIDRs), pre-execution synchronous `os.fsync` JSONL + SQLite immutable audit writes, TTL auto-expiry reaper, and single-command `revert_all` firewall cleanup.

---

## Installation & Setup (Windows 10/11)

> [!TIP]
> **Admin vs. Standard PowerShell:**
> - **Offline PCAP Replay, Streamlit SOC Dashboard, ML Training & Pytest Suite:** Run cleanly in a standard (non-Admin) PowerShell window.
> - **Live Suricata NIC Capture & Live Windows Defender Firewall Rules (`dry_run: false`):** Require running PowerShell via **Run as administrator**.

### 1. Prerequisites

- **Python 3.11+** (tested on 64-bit Windows 10/11 with Python `3.13.13`).
- **Npcap** (from [npcap.com](https://npcap.com/)): Install with **Install Npcap in WinPcap API-compatible Mode** and **Support loopback traffic** checked (see [docs/windows_suricata_setup.md](docs/windows_suricata_setup.md)).
- **Suricata Windows MSI** (tested on **Suricata `8.0.8` 64-bit MSI** from [suricata.io/download](https://suricata.io/download/)).

### 2. Clone & Install Dependencies

```powershell
git clone https://github.com/Jaindu-Net/CodeAlpha_SentinelIDS.git
cd CodeAlpha_SentinelIDS
powershell -ExecutionPolicy Bypass -File scripts\setup_venv.ps1
```

Or set up `.venv` manually:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

> [!NOTE]
> If PowerShell restricts local script activation, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once in your terminal.

### 3. Verify Environment & Validate Suricata Rules (`suricata -T`)

```powershell
powershell -ExecutionPolicy Bypass -File scripts\start_suricata.ps1 -Mode test
powershell -ExecutionPolicy Bypass -File scripts\check_environment.ps1
```

Confirm `[PASS] Npcap Service Status`, `[PASS] Suricata Binary`, and `[PASS] suricata -T configuration valid.` appear before live capture.

---

## How to Use SentinelIDS (Dual Mode Guide)

Both interfaces share the exact same SQLite forensic store (`data/sentinel_forensics.db`), audit logs, and correlation pipeline.

### Mode 1: Enterprise SOC Web Dashboard

Launch the Streamlit SOC console directly in PowerShell (bound locally):

```powershell
.\.venv\Scripts\streamlit.exe run dashboard\app.py
```

When the Streamlit onboarding prompt asks for an email on first launch, press **Enter** to skip (`gatherUsageStats = false` is already set in [.streamlit/config.toml](.streamlit/config.toml)). Open **http://127.0.0.1:8501**.

#### Step-by-Step A: Offline PCAP Replay & Analysis (No Admin Required)

Verified end-to-end against `tests\fixtures\sample_attack.pcap` (159 packets triggering all 8 rule groups):

```powershell
# 1. Replay PCAP through Suricata to generate logs\eve.json
powershell -ExecutionPolicy Bypass -File scripts\start_suricata.ps1 -Mode replay -PcapPath tests\fixtures\sample_attack.pcap

# 2. Ingest eve.json into SQLite (normalization, correlation, dry-run response audit)
.\.venv\Scripts\python.exe sentinel.py run --mode replay --eve logs\eve.json

# 3. Open the SOC Dashboard
.\.venv\Scripts\streamlit.exe run dashboard\app.py
```

#### Step-by-Step B: Live Lab Capture, Attack Simulation & Kill Switch (Admin PowerShell)

Follow the full presentation workflow documented in [docs/demo_script.md](docs/demo_script.md):

```powershell
# Terminal 1 (Admin): Live Suricata capture on your VMware / LAN adapter IP
powershell -ExecutionPolicy Bypass -File scripts\start_suricata.ps1 -Mode live -Interface "192.168.182.1"

# Terminal 2: Start SentinelIDS pipeline + local SSH/HTTP honeypot + Dashboard
powershell -ExecutionPolicy Bypass -File scripts\start_sentinel.ps1

# Terminal 3: Run safe multi-stage lab attack chain against 127.0.0.1 or owned VM
.\.venv\Scripts\python.exe scripts\simulate_attacks.py correlation-chain --target 127.0.0.1

# Emergency Kill Switch: Revert all session/firewall rules cleanly
powershell -ExecutionPolicy Bypass -File scripts\revert_all.ps1 -AllSessions -LiveSweep
```

#### Dashboard Workspace & Controls Reference

| UI Area / Tab | Capabilities & Telemetry Displayed |
|---|---|
| **Command Header & Filter Bar** | Persistent `Session Scope`, `Filter Source IP`, `Severity Filter`, `Auto-Refresh`, and `Refresh` bar synchronized across header chips, KPIs, and MITRE charts |
| **KPI Strip (5 Cards)** | `Raw & ML Alerts`, `Escalations`, `Honeypot Hits`, `Responses`, and `ATT&CK Coverage` |
| **Command Overview** | `Alert Severity Posture` donut, stacked `Top Offending Source IPs` (`Raw / ML` vs `Correlated`), `MITRE ATT&CK Tactic Breakdown`, and top 3 incident cards |
| **Live Alert Feed** | Full searchable alert table (`Suricata` + `ML Anomaly`) + Excel formula-safe CSV export (`sentinel_alerts.csv`) |
| **MITRE ATT&CK Matrix** | Ordered tactic breakdown + `Tactic x Technique Coverage Matrix` heatmap + technique hit breakdown table |
| **Correlations** | Escalated multi-stage incident cards (`CORR-001`–`CORR-005`) with confidence bar, evidence trace, and ATT&CK tags |
| **Honeypot Traps** | Decoy SSH `2222` & HTTP `8088` interaction log with byte counts and redacted payload previews |
| **Response & Audit** | Filtered `responses_taken` table alongside the immutable `response_audit.jsonl` append-only trail |
| **Forensic Timeline** | ISO-8601 UTC window reconstruction plotting `raw_alert`, `ml_anomaly`, `correlated_alert`, `honeypot_hit`, and `response_action` across `unified_timeline` |
| **Sidebar (`<<` / `>>` Toggle)** | `Response Guard` (`Dry-Run Mode Enabled` vs `Active Firewall Armed` + Kill Switch command), `ML Heuristic Layer` (holdout FPR / training hint), and `Sensor Pipeline` stack |

---

### Mode 2: Headless CLI Operations

SentinelIDS runs 100% natively without launching the browser UI. Telemetry persists directly into `logs/*.jsonl` and `data/sentinel_forensics.db` for terminal workflows or delayed UI inspection.

#### Offline Replay, Standalone Honeypot & ML Training

```powershell
# Replay an existing eve.json (plus optional honeypot JSONL) into SQLite
.\.venv\Scripts\python.exe sentinel.py run --mode replay --eve logs\eve.json --honeypot-log logs\honeypot_events.jsonl

# Run only the local fake SSH (2222) and fake HTTP /admin (8088) honeypot listeners
.\.venv\Scripts\python.exe sentinel.py honeypot

# Generate benign baseline HTTP traffic while Suricata captures, then train Isolation Forest
.\.venv\Scripts\python.exe scripts\sim_traffic_baseline.py --duration 120 --interval 0.5
.\.venv\Scripts\python.exe sentinel.py train-ml --eve logs\eve.json
```

#### Live Pipeline & Safe Lab Attack Scenarios

```powershell
# Start live correlation + honeypot + audit response from current log EOF
.\.venv\Scripts\python.exe sentinel.py run --mode live --from-end

# Live mode allowing firewall rules ONLY if config/settings.yaml sets dry_run: false
.\.venv\Scripts\python.exe sentinel.py run --mode live --enable-active-response

# Trigger all 8 detection signatures or individual lab scenarios (loopback / RFC1918 only)
.\.venv\Scripts\python.exe scripts\simulate_attacks.py all-rules --target 127.0.0.1
.\.venv\Scripts\python.exe scripts\simulate_attacks.py slow-scan --target 127.0.0.1 --delay 6.0

# CLI Emergency Kill Switch
.\.venv\Scripts\python.exe sentinel.py revert --all-sessions --live
```

---

## Full Command-Line Reference

### `sentinel.py` Subcommands & Flags

| Command / Flag | Default | Description |
|---|---|---|
| `--settings <path>` | `config/settings.yaml` | Path to YAML configuration file |
| `run --mode` | `live` | Pipeline execution mode (`live` or `replay`) |
| `run --eve <path>` | `config` `eve_log_path` | Path to Suricata `eve.json` (used in `replay`) |
| `run --honeypot-log <path>` | `None` | Optional `honeypot_events.jsonl` to merge during `replay` |
| `run --no-honeypot` | `False` | Disable the embedded SSH/HTTP honeypot during `live` runs |
| `run --from-end` | `False` | Begin tailing `eve.json` / honeypot logs from current EOF |
| `run --enable-active-response` | `False` | Permit live Windows Firewall rules when `response.dry_run` is `false` |
| `honeypot` | — | Run standalone local SSH (`2222`) & HTTP (`8088`) deception server |
| `train-ml --eve <path>` | Required | Train `StandardScaler + IsolationForest` from baseline `eve.json` |
| `revert --all-sessions` | `False` | Revert un-reverted quarantine records across all sessions (otherwise latest) |
| `revert --live` | `False` | Execute actual `Remove-NetFirewallRule` cleanup even if config defaults to `dry_run` |

### PowerShell & Attack Simulator Scripts

| Script | Parameters | Purpose |
|---|---|---|
| `scripts\setup_venv.ps1` | `-PythonExe`, `-UpgradePip` | Create `.venv` and install `requirements.txt` |
| `scripts\check_environment.ps1` | `-SuricataExe`, `-SuricataConfig` | Audit Admin rights, Python, Npcap driver, Suricata `-T`, and `nmap --iflist` |
| `scripts\start_suricata.ps1` | `-Mode (live\|replay\|test)`, `-Interface`, `-PcapPath`, `-RenderOnly` | Render `config/suricata.yaml` from template and launch Suricata |
| `scripts\start_sentinel.ps1` | `-NoHoneypot`, `-EnableActiveResponse`, `-DashboardPort` | Launch Streamlit dashboard alongside `sentinel.py run --mode live` |
| `scripts\revert_all.ps1` | `-SessionId`, `-AllSessions`, `-LiveSweep` | Emergency Kill Switch invoking `response.revert_all` + NetSecurity rule sweep |
| `scripts\simulate_attacks.py` | `scenario` + `--target` + `--delay` | Emit safe lab traffic (`icmp-sweep`, `port-scan`, `brute-force`, `scanner-ua`, `plaintext-creds`, `malicious-dns`, `dos-burst`, `custom-traversal`, `honeypot-probe`, `correlation-chain`, `slow-scan`, `all-rules`) |

---

## Runtime Outputs, Security & Privacy

Runtime artifacts stay cleanly separated from tracked source files via [.gitignore](.gitignore):

- `config/suricata.yaml` — Rendered locally by `start_suricata.ps1` from `config/suricata.yaml.template` using local workstation paths (**gitignored**).
- `logs/eve.json`, `logs/fast.log`, `logs/suricata.log`, `logs/stats.log` — Suricata captures & runtime logs (**gitignored**).
- `logs/honeypot_events.jsonl` — Captured deception probes with sensitive fields (`password=`, `secret=`, `token=`, etc.) masked in `payload_preview` (**gitignored**).
- `logs/response_audit.jsonl` — Append-only `os.fsync` pre-execution intent (`intent`), outcome (`outcome`), and rollback (`reversion`) JSONL audit trail (**gitignored**).
- `data/sentinel_forensics.db` — SQLite WAL forensic database (`-wal`, `-shm`, `-journal` ignored via **gitignored** `data/` & `*.db*`).
- `ml_anomaly/models/*.joblib`, `*.pkl`, `baseline_metrics.json` — Locally trained Isolation Forest model artifacts and holdout FPR metrics (**gitignored**).

> [!NOTE]
> All operational logs use `RedactingFormatter` ([core/logging_utils.py](core/logging_utils.py)), config parsers strictly reject string-coerced `"false"` safety overrides and shell-unsafe `firewall_rule_group` names ([core/config.py](core/config.py)), and dashboard CSV downloads neutralize spreadsheet formula prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`).

---

## Architecture & Project Layout

```mermaid
flowchart LR
    NET["Lab Traffic (Npcap / PCAP Replay)"] --> SUR["Suricata 8 Engine (local.rules)"]
    SUR -->|"eve.json"| TAIL["MultiFileTailer (watchdog + rotation safe)"]
    HP["Local Honeypot (SSH 2222 / HTTP 8088)"] -->|"honeypot_events.jsonl"| TAIL
    TAIL --> NORM["EventNormalizer + MITRE Tagging"]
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
|---|---|
| [sentinel.py](sentinel.py) | Unified CLI orchestrator (`SentinelPipeline`, `run_live`, `run_replay`, `honeypot`, `train-ml`, `revert`) |
| [core/](core) | Canonical frozen dataclasses, UTC ISO-8601 helpers, verified MITRE catalog, redacting logger, validated YAML loader |
| [rules/local.rules](rules/local.rules) | 12 custom Suricata rules (`1000001`–`1000012`) embedding MITRE tactic/technique metadata |
| [storage/](storage) | WAL-mode SQLite schema ([schema.sql](storage/schema.sql): 5 tables + immutable audit table + `unified_timeline` view) & thread-safe `ForensicRepository` |
| [correlation/](correlation) | Partial-line/rotation-safe `MultiFileTailer`, `normalize_raw_record`, bounded `HostWindowStore`, and `CorrelationEngine` (`CORR-001`–`CORR-005`) |
| [ml_anomaly/](ml_anomaly) | 10-second host flow `StreamingFeatureAggregator`, shuffled holdout `trainer.py`, and `AnomalyDetector` |
| [honeypot/](honeypot) | Asyncio decoy SSH (`fake_ssh.py`) and HTTP `/admin` (`fake_http.py`) managed by `HoneypotServer` |
| [response/](response) | Fail-closed `AllowlistGuard`, synchronous `AuditLogger`, tiered `ResponseEngine` with TTL reaper, `WindowsFirewallManager`, toast `notifier`, and `revert_all` |
| [dashboard/](dashboard) | Streamlit SOC console ([app.py](dashboard/app.py)), Plotly card builders ([charts.py](dashboard/charts.py)), repository queries ([queries.py](dashboard/queries.py)), and CSS theme ([theme.py](dashboard/theme.py)) |
| [scripts/](scripts) | Setup, environment check, Suricata renderer/runner, sentinel launcher, emergency kill switch, and safe lab simulators |
| [config/](config) | `settings.yaml`, `allowlist.yaml`, `suricata.yaml.template`, `classification.config`, `reference.config`, `threshold.config`, and capture notes |
| [tests/](tests) | 35 unit, integration, async honeypot, AppTest dashboard, and regression tests + synthetic `sample_attack.pcap` & `sample_eve.jsonl` fixtures |
| [docs/](docs) | [architecture.md](docs/architecture.md), [windows_suricata_setup.md](docs/windows_suricata_setup.md), [ml_methodology.md](docs/ml_methodology.md), [limitations_and_gaps.md](docs/limitations_and_gaps.md), [demo_script.md](docs/demo_script.md) |

---

## Detection Rules, Correlation & ML Layer

### Suricata Signature Rules (`rules/local.rules`)

| SID | Rule Summary | Mechanism | MITRE Technique | Tactic |
|---|---|---|---|---|
| `1000001` | ICMP Sweep Detection | `itype:8`, `threshold count 5 / 10s` (above 4-ping Windows baseline) | `T1018` Remote System Discovery | Discovery (`TA0007`) |
| `1000002` | TCP SYN Port Scan | `flags:S,CE`, `threshold count 15 / 10s` | `T1046` Network Service Discovery | Discovery (`TA0007`) |
| `1000003`–`1000006` | SSH / RDP / FTP Brute Force | `detection_filter count 5 / 30s` + FTP `PASS`/`530` *(tracks attacker IP)* | `T1110.001` Password Guessing | Credential Access (`TA0006`) |
| `1000007` | Scanner HTTP User-Agent | `http.user_agent` PCRE (`sqlmap`, `nikto`, `nmap`, `SentinelScanner`, etc.) | `T1595` Active Scanning | Reconnaissance (`TA0043`) |
| `1000008` | Plaintext HTTP POST Credentials | `http.method:POST` + `http.request_body` password/token match | `T1040` Network Sniffing | Credential Access (`TA0006`) |
| `1000009` | Test Malicious C2 DNS | `dns.query` matching RFC-reserved `.invalid` lab domain | `T1071.004` DNS C2 | Command and Control (`TA0011`) |
| `1000010`–`1000011` | High SYN / UDP Flood Volume | TCP SYN `100 / 5s` & UDP `150 / 5s` thresholds | `T1498.001` Direct Network Flood | Impact (`TA0040`) |
| `1000012` | **Custom Rule:** Path Traversal / Secret File Probe | `http.uri` matching `../`, `%2e%2e`, `/.env`, `/.git/config`, `/etc/passwd` | `T1190` Exploit Public-Facing App | Initial Access (`TA0001`) |

### Multi-Stage Correlation Rules (`correlation/engine.py`)

| Rule ID | Title | Signals Combined | Window | Output Tier (Confidence) |
|---|---|---|---|---|
| `CORR-001` | Likely Active Intrusion Attempt | Recon (`T1018` / `T1046` / `T1595`) → Credential Access (`T1110` / `T1040`) | `60s` | `HIGH` (`85%`) · `T1110` |
| `CORR-002` | Confirmed Hostile Reconnaissance | Local Honeypot Hit (`is_honeypot=True`) + Real-Host Suricata Alert | `120s` | `CRITICAL` (`95%`) · `T1595` |
| `CORR-003` | Post-Probe C2 or Credential Staging | Prior Probe/Brute/Exploit/Honeypot → Malicious DNS (`T1071.004`) / `T1040` | `180s` | `HIGH` (`85%`) · `T1071.004` / `T1040` |
| `CORR-004` | Behavioral Anomaly + Weak Signal | ML Outlier (`IsolationForest`) + `>= 3` unique ports or weak Suricata alert | `90s` | `HIGH` (`80%`) · `T1046` |
| `CORR-005` | Confirmed Volumetric Flood Attack | Volumetric DoS alert (`T1498.001`) + ML traffic-rate outlier | `30s` | `CRITICAL` (`90%`) · `T1498.001` |

### Supplementary ML Anomaly Layer (`ml_anomaly/`)

> [!IMPORTANT]
> The `IsolationForest` layer is strictly a **supplementary behavioral heuristic**, not a replacement for deterministic Suricata rules.

- **7 Per-Host Features (10s Event-Time Windows, `min_packets_per_window=3`):** `packets_per_sec`, `bytes_per_sec`, `unique_dest_ports`, `unique_dest_ips`, `flows_per_sec`, `avg_bytes_per_packet`, and `unestablished_flow_ratio`.
- **Synthetic Benchmark Result ([tests/test_ml_anomaly.py](tests/test_ml_anomaly.py)):** Trained across 40 benign 10s windows (`contamination=0.03`, `n_estimators=150`), holdout validation FPR measured `<= 15%` while flagging an injected 10-port unestablished probe window (`192.168.56.99`) that fell below Suricata's 15-port threshold (`CORR-004` candidate).

---

## Running Automated Tests

All **35 automated tests** (`pytest`) pass across configuration validation, MITRE mapping, tailer rotation, SQLite WAL timelines, correlation boundaries, ML feature extraction/training, asyncio honeypot capture, allowlist/kill-switch guarantees, Streamlit `AppTest` rendering, and regression checks:

```powershell
# Run the complete pytest test suite (tests run offline using fixtures & mocked runners)
.\.venv\Scripts\python.exe -m pytest -v

# Check cyclomatic complexity, lint rules & Suricata rule syntax
flake8 --max-complexity=12 --max-line-length=100 core storage correlation ml_anomaly honeypot response dashboard sentinel.py scripts tests
powershell -ExecutionPolicy Bypass -File scripts\start_suricata.ps1 -Mode test
```

> [!WARNING]
> Live Windows Defender Firewall `New-NetFirewallRule` / `Remove-NetFirewallRule` execution is mocked in automated pytest runs (`tests/test_response_allowlist.py`) so CI never alters host firewall state. Live Suricata capture on network adapters requires Admin PowerShell and Npcap installed.

---

## Limitations & Detection Gaps

Detailed engineering notes live in [docs/limitations_and_gaps.md](docs/limitations_and_gaps.md):

1. **Slow-Scan Threshold Evasion (`slow-scan`):** Probing 1 TCP port every 6–10 seconds stays below Suricata's `15 SYNs / 10s` threshold (`sid:1000002`) and can fall under `min_packets_per_window=3` within 10s ML buckets.
2. **Encrypted Protocol Visibility:** Post-handshake SSH/RDP authentication relies on connection-rate heuristics, and TLS/HTTPS hides URIs, headers, and HTTP POST credentials from Suricata without TLS inspection.
3. **Windows Loopback Capture Crash (`Suricata 8.0.8`):** Live capture directly on `\Device\NPF_Loopback` (`DLT_NULL`) triggers an `msvcrt.dll` (`0xc0000005`) access violation in Suricata `8.0.8` on Windows 11. Live multi-host capture uses VMware/LAN Ethernet interfaces (e.g., `192.168.182.1`), while single-machine testing uses offline PCAP replay (`-Mode replay`).
4. **Windows Filtering Platform Loopback Bypass:** Pure `127.0.0.1` loopback IPC skips standard `New-NetFirewallRule -RemoteAddress` blocks (and `127.0.0.1` is hard-allowlisted in `response/allowlist.py`), so live firewall drops require a VM or LAN peer target.
5. **Suricata `flow` Emission Lag & Bursty Workstations:** `event_type: "flow"` events emit upon flow closure/timeout (`config/suricata.yaml.template` shortens lab timeouts), and noisy workstation software updates/browsers require a representative 10–15 minute clean baseline for ML tuning.

---

## Technology Stack

| Component | Technology |
|---|---|
| **Packet Inspection & Rules** | Suricata `8.0.8` MSI + Npcap + custom `local.rules` with MITRE metadata |
| **Core Runtime & Orchestration** | Python `3.11+` (`3.13`), `watchdog`, PyYAML |
| **Forensic Storage** | SQLite (WAL mode, parameterized queries, `unified_timeline` SQL view) |
| **ML Behavioral Anomaly Layer** | `scikit-learn` (`StandardScaler` + `IsolationForest`), `NumPy`, `Pandas`, `joblib` |
| **Deception Listeners** | Python `asyncio` bounded SSH (`2222`) & HTTP `/admin` (`8088`) servers |
| **Automated Response & Audit** | Windows Defender Firewall (`NetSecurity` PowerShell), `winotify`, synchronous `os.fsync` JSONL + SQLite |
| **SOC Dashboard** | Streamlit (`@st.fragment` non-blocking refresh) + Plotly + Obsidian CSS theme |
| **Testing & Quality** | `pytest`, `pytest-asyncio`, Streamlit `AppTest`, `flake8` |

---

## Legal & Ethical Use

- Operate **SentinelIDS** strictly on loopback (`127.0.0.1`), personal lab VMs, or networks you own or hold explicit written permission to monitor.
- Simulation scripts (`scripts/simulate_attacks.py`, `scripts/sim_traffic_baseline.py`) hard-block any non-loopback / non-RFC1918 public target.
- Keep `response.dry_run: true` unless intentionally testing supervised quarantine rules against an isolated lab VM, and verify rollback anytime via `scripts\revert_all.ps1 -AllSessions -LiveSweep`.

---

## License & Acknowledgments

- **License:** Licensed under the MIT License — see [LICENSE](LICENSE) for full terms.
- **Program:** CodeAlpha Cyber Security Internship (`CodeAlpha_SentinelIDS`).
- **Open-Source Ecosystem:** Suricata, Npcap, Streamlit, Plotly, scikit-learn, Watchdog, NumPy, Pandas, PyYAML, winotify, and pytest.

Developed by **Jaindu De Zoysa** (`Jaindu-Net`) — CodeAlpha Cyber Security Internship
