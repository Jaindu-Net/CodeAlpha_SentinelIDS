# Limitations & Detection Gaps

These limitations were identified through design analysis, Windows platform testing, and the `slow-scan` gap scenario in [simulate_attacks.py](file:///d:/CodeAlpha_SentinelIDS/scripts/simulate_attacks.py).

## 1. Slow-Scan Threshold Evasion (`scripts/simulate_attacks.py slow-scan`)
- **Why it slips past signatures**: Rule 2 (`sid:1000002`) triggers at `15 TCP SYN packets in 10 seconds`. Probing **1 port every 6–10 seconds** generates ~1–2 SYNs per 10s window, staying completely beneath Suricata's fast threshold.
- **ML Window Trade-off**: Because `ml_anomaly` aggregates 10-second windows with `min_packets_per_window=3`, an ultra-slow scan (1 SYN per 10s) also produces < 3 packets per bucket and will not trigger the ML layer unless correlation tracks unique destination ports over a much longer 5–30 minute horizon (future work; current max window is 300s).

## 2. Encrypted Protocol Blindness
- **SSH / RDP Brute Force (`T1110.001`)**: Payload contents after handshake are encrypted, so `rules/local.rules` infers brute force from connection/SYN frequency rather than observing actual invalid password responses. Legitimate automated tools opening rapid sequential SSH connections can cause false positives.
- **HTTPS / TLS Payloads**: Rules 4 (`User-Agent`), 5 (plaintext `POST` passwords), and 8 (`/.env` / path traversal) inspect unencrypted HTTP only. Encrypted HTTPS traffic hides HTTP headers, URIs, and request bodies from Suricata without an authorized TLS termination proxy.

## 3. Windows Firewall Loopback (`127.0.0.1`) Enforcement Limitation
- On Windows 10/11, Windows Filtering Platform optimizes pure `127.0.0.1` loopback IPC before standard `New-NetFirewallRule -RemoteAddress` filters apply — **and `127.0.0.1` is permanently allowlisted in `response/allowlist.py` so the host never blocks itself**.
- Live firewall blocking must therefore be demonstrated against an owned VM / second LAN peer IP (e.g., on `VMnet1` or `VMnet8`), whereas loopback tests validate dry-run auditing, allowlist refusal, and rule syntax cleanly.

## 4. Suricata `eve.json` `flow` Emission Lag
- Suricata writes `event_type: "flow"` entries only when a flow closes or hits `flow-timeouts`. Long-lived active connections delay ML feature updates until closure; `suricata.yaml.template` mitigates this for lab tests via shortened timeouts (`tcp.new: 10`, `tcp.closed: 2`).

## 5. ML Baseline Sensitivity on Bursty Dev Workstations
- Opening browser tabs, package managers, or Windows updates creates brief multi-port connection spikes. Keeping false positives low requires collecting a clean baseline representative of normal workstation usage (`>= 10–15 minutes`) and reviewing z-score feature attributions rather than treating ML scores as sole block triggers.

## 6. Suricata 8.0.8 Windows Loopback (`\Device\NPF_Loopback` / `DLT_NULL`) Crash
- Live testing against Suricata `8.0.8` with Npcap `1.10.6` on Windows 11 confirmed that capturing directly on `\Device\NPF_Loopback` (`DLT_NULL`) triggers an unhandled access violation (`0xc0000005` in `msvcrt.dll`) on arrival of the first loopback packet, whereas capturing on Ethernet/VMware adapters (`VMnet1` `192.168.182.1`, Wi-Fi `192.168.8.182`) and offline PCAP replay (`suricata -r`) run stably.
- Live multi-host testing therefore uses an Ethernet/VM adapter (`192.168.182.1`), while single-machine testing uses `suricata -r tests\fixtures\sample_attack.pcap` (which triggers all 8 detection rules cleanly).
