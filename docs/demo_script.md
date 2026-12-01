# SentinelIDS ~4-Minute Live Demo Script

> **Pre-Demo Safety Check:** Confirm you are targeting `127.0.0.1` or an owned isolated VM IP only, and confirm whether you want `dry_run: true` (safe audit demo) or `dry_run: false` (supervised VM IP live firewall demo with instant kill-switch revert).

---

### Minute 0:00 – 0:45 | Environment & Startup
1. Show `scripts\check_environment.ps1` passing (Npcap running, Suricata `suricata -T` valid, Python `.venv` ready).
2. Terminal 1 (Suricata on VM/LAN adapter — e.g. `VMnet1` `192.168.182.1`; or use `-Mode replay -PcapPath tests\fixtures\sample_attack.pcap` if single-host without a VM):
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\start_suricata.ps1 -Mode live -Interface "192.168.182.1"
   ```
3. Terminal 2 (Pipeline + Honeypot + Dashboard):
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\start_sentinel.ps1
   ```
   *(Point out the startup banner confirming `dry_run=True` default and local honeypot ports `2222`/`8088`.)*

### Minute 0:45 – 2:00 | Multi-Stage Attack Sequence & Honeypot Hit
4. Terminal 3 (Trigger correlated multi-stage lab chain against `127.0.0.1` or owned VM):
   ```powershell
   .\.venv\Scripts\python.exe scripts\simulate_attacks.py correlation-chain --target 127.0.0.1
   ```
5. Narrate the 4 stages firing in order:
   - Honeypot trap hit (`ssh_fake` + `http_fake`)
   - TCP SYN port scan (`T1046`)
   - SSH brute-force burst (`T1110.001`)
   - Test malicious `.invalid` DNS query (`T1071.004`)

### Minute 2:00 – 3:15 | SOC Dashboard & MITRE ATT&CK Matrix
6. Switch to Streamlit UI (`http://127.0.0.1:8501`):
   - **Live Alert Feed**: show Suricata signatures + ATT&CK IDs.
   - **MITRE ATT&CK Matrix**: show detections grouped across Reconnaissance, Discovery, Credential Access, and Command & Control.
   - **Correlation Escalations**: show `CORR-001` (*Likely Active Intrusion Attempt*), `CORR-002` (*Confirmed Hostile Reconnaissance*), and `CORR-003` (*Post-Probe C2 Signal*).
   - **Honeypot Hit Log**: show captured banner/payload bytes from the decoy services.
   - **Forensic Timeline**: show chronological swimlane reconstructing honeypot -> scan -> brute force -> correlation -> response.

### Minute 3:15 – 4:00 | Auditable Response & Live Kill Switch
7. Open **Response & Audit History** tab: show the immutable audit trail (`intent_pending` -> `dry_run` or `executed` on VM IP, plus allowlist protection of `127.0.0.1`/gateway/DNS).
8. Run the emergency Kill Switch live in Terminal 3:
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\revert_all.ps1 -LiveSweep
   ```
9. Confirm output `[PASS] Zero active SentinelIDS Windows Firewall rules remain.` and refresh the Audit History tab showing the `reverted` entries (`actor=manual_kill_switch`).
