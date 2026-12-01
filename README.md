# SentinelIDS

**Multi-Stage Intrusion Detection, MITRE ATT&CK Mapping, Supplementary ML Anomaly Detection, Deception Honeypot & Auditable Response System (Windows 10/11 + Suricata + Python 3.11+)**

---

## Overview

**SentinelIDS** goes beyond single-rule packet alerting by correlating independent weak signals across rolling event-time windows, mapping every detection to the **MITRE ATT&CK** Enterprise matrix, layering an **Isolation Forest** statistical outlier detector over flow telemetry, operating a local-only **low-interaction honeypot**, and routing high-confidence threats through an **auditable, dry-run-by-default automated response engine** backed by SQLite forensic timelines and an instant kill switch.

```mermaid
flowchart LR
    NET["Lab Traffic (Npcap / PCAP Replay)"] --> SUR["Suricata Engine (local.rules)"]
    SUR -->|"eve.json"| TAIL["MultiFileTailer"]
    HP["Defensive Honeypot (Fake SSH / HTTP)"] -->|"honeypot_events.jsonl"| TAIL
    TAIL --> NORM["EventNormalizer + MITRE Tagging"]
    NORM --> CORR["CorrelationEngine (Event-Time Windows)"]
    NORM --> ML["ML Anomaly Layer (Isolation Forest)"]
    ML --> CORR
    NORM --> DB[("SQLite Forensic Store (WAL)")]
    CORR --> DB
    CORR --> RESP["ResponseEngine (Allowlist + Dry-Run Default)"]
    RESP -->|"1. Audit First"| AUDIT[("response_audit.jsonl + SQLite")]
    RESP -->|"2. Tiered Action"| FW["Windows Firewall / Toast"]
    KILL["Kill Switch (revert_all.ps1)"] --> FW
    DB --> DASH["Streamlit SOC Dashboard"]
```

---

## Project Structure

```text
CodeAlpha_SentinelIDS/
├── config/        # settings.yaml, allowlist.yaml, suricata.yaml.template, setup notes
├── core/          # Shared schemas, UTC timestamping, MITRE catalog, validated YAML loader
├── rules/         # local.rules (8+ commented Suricata rules with ATT&CK metadata)
├── storage/       # WAL SQLite schema (5 tables + audit log + unified_timeline view)
├── correlation/   # Resilient eve.json tailer/replay, normalizer, event-time window engine
├── ml_anomaly/    # Feature extractor, Isolation Forest trainer + FPR metrics, detector
├── honeypot/      # Asyncio local fake SSH & HTTP /admin traps feeding correlation
├── response/      # Allowlist guard, audit-first logger, toast, firewall wrapper, kill switch
├── dashboard/     # Streamlit + Plotly SOC UI (Live Feed, ATT&CK Matrix, Timeline)
├── scripts/       # PowerShell setup/check/start/kill-switch & safe lab attack simulators
├── tests/         # pytest unit & end-to-end integration test suite
└── docs/          # Architecture, Windows install guide, ML methodology, gaps, demo script
```

---

## Quickstart (Windows 10/11 Lab)

1. **Install Prerequisites**: See [docs/windows_suricata_setup.md](docs/windows_suricata_setup.md) to ensure **Npcap** (with WinPcap API-compatible + loopback support) and the **Suricata Windows MSI** are installed.
2. **Setup Python Virtual Environment**:
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\setup_venv.ps1
   powershell -ExecutionPolicy Bypass -File scripts\check_environment.ps1
   ```
3. **Validate Suricata Rules (`suricata -T`)**:
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\start_suricata.ps1 -Mode test
   ```
4. **Run Automated Tests (`pytest`)**:
   ```powershell
   .\.venv\Scripts\python.exe -m pytest -v
   ```
5. **Launch Live Lab Pipeline + Dashboard** *(dry-run stays enabled by default)*:
   ```powershell
   # Terminal 1 (Suricata live capture on VM/LAN adapter; see docs/windows_suricata_setup.md)
   powershell -ExecutionPolicy Bypass -File scripts\start_suricata.ps1 -Mode live -Interface "192.168.182.1"

   # Terminal 2 (SentinelIDS pipeline, honeypot, and Streamlit dashboard)
   powershell -ExecutionPolicy Bypass -File scripts\start_sentinel.ps1
   ```
6. **Offline PCAP Replay Mode** *(verified with `tests\fixtures\sample_attack.pcap` triggering all 8 rules)*:
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\start_suricata.ps1 -Mode replay -PcapPath tests\fixtures\sample_attack.pcap
   .\.venv\Scripts\python.exe sentinel.py run --mode replay --eve logs\eve.json
   .\.venv\Scripts\streamlit.exe run dashboard\app.py
   ```

---

## Key Subsystems

- **Signature Rules & MITRE ATT&CK Mapping** ([rules/local.rules](rules/local.rules), [docs/architecture.md](docs/architecture.md)):
  - 12 custom SIDs (`1000001`–`1000012`) covering ICMP sweeps (`T1018`), TCP SYN scans (`T1046`), SSH/RDP/FTP `detection_filter` brute-force (`T1110.001`), scanner HTTP User-Agents (`T1595`), plaintext HTTP POST credentials (`T1040`), test `.invalid` C2 DNS (`T1071.004`), flood volume (`T1498.001`), and a custom HTTP path-traversal / `.env` probe rule (`T1190`).
- **Multi-Stage Correlation Engine** ([correlation/engine.py](correlation/engine.py)):
  - Chains weak/independent alerts using **event-time** per-host windows (`CORR-001`..`CORR-005`), ensuring deterministic parity between live capture and PCAP replay.
- **Supplementary ML Anomaly Layer** ([ml_anomaly/](ml_anomaly/), [docs/ml_methodology.md](docs/ml_methodology.md)):
  - **Disclaimer:** This scikit-learn `IsolationForest` layer is strictly a **supplementary heuristic layer**, not a replacement for deterministic Suricata signature rules. It flags statistical traffic outliers across 7 per-host flow features and logs its holdout validation **False-Positive Rate** in `ml_anomaly/models/baseline_metrics.json`. (In synthetic baseline testing via `pytest`, holdout FPR remained `<= 15%` while catching an injected 10-port probe window below Suricata's signature threshold.)
- **Defensive Honeypot** ([honeypot/server.py](honeypot/server.py)):
  - Binds strictly to local interfaces (`127.0.0.1` by default) to capture SSH banner and HTTP `/admin` probes, feeding them directly into correlation (`CORR-002`) and SQLite.
- **Auditable Response & Kill Switch** ([response/](response/), [scripts/revert_all.ps1](scripts/revert_all.ps1)):
  - Tiered responses (`LOG` → `NOTIFY` → `QUARANTINE`), **dry-run default**, fail-closed allowlist protecting loopback/self/gateway/DNS/configured IPs, synchronous `fsync` audit logging before execution, TTL auto-expiry, and instant `revert_all` rollback.

---

## Limitations & Detection Gaps

See [docs/limitations_and_gaps.md](docs/limitations_and_gaps.md) for honest testing notes, including:
- **Slow-scan evasion** (`scripts/simulate_attacks.py slow-scan` probing 1 port every 6–10s stays below Suricata's `15 SYNs / 10s` rule threshold and can fall below 10s ML window minimums).
- **Encrypted payload visibility** (SSH/RDP brute force relies on connection rate; HTTPS hides HTTP POST credentials and URIs).
- **Windows Firewall loopback constraint** (`127.0.0.1` loopback IPC is skipped by standard WFP IP block rules and hard-allowlisted; live packet-drop quarantine testing requires a local VM/LAN peer IP).

---

## Legal & Ethical Use

SentinelIDS is strictly a **defensive educational and lab research tool** intended solely for monitoring networks and systems **you own or have explicit written authorization to test** (`127.0.0.1` or an isolated private lab VM).
- All attack-simulation scripts enforce `validate_lab_target()` and **refuse any public/external IP address**.
- No component performs offensive exploitation, packet-evasion crafting, or external scanning.

---

## Demo Walkthrough

Follow the ~4-minute live presentation runbook in [docs/demo_script.md](docs/demo_script.md).

## License

MIT License — see [LICENSE](LICENSE).
