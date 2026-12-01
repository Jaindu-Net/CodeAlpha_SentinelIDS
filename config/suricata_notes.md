# Suricata Windows Setup & Configuration Notes

## 1. Official Windows Installation Prerequisites
1. **Npcap** (installed with **"Install Npcap in WinPcap API-compatible Mode"** checked):
   - Download: https://npcap.com/
   - Note: Verify your interfaces via `nmap --iflist` or `scripts/check_environment.ps1` (Suricata 8.0.8 does not expose `--list-interfaces`).
2. **Suricata Official Windows MSI (64-bit)**:
   - Download from: https://suricata.io/download/ (tested on `Suricata-8.0.8-1-64bit.msi`).
   - Default install directory: `C:\Program Files\Suricata\`
   - Confirm CLI works in PowerShell:
     ```powershell
     & "C:\Program Files\Suricata\suricata.exe" -V
     powershell -ExecutionPolicy Bypass -File scripts\check_environment.ps1
     ```

## 2. Critical Windows / Npcap Tuning in `suricata.yaml`
- **Ethernet / VMware Adapter vs. Windows Loopback (`\Device\NPF_Loopback`)**:
  - **Empirical Suricata 8.0.8 Windows finding:** Live capture on `\Device\NPF_Loopback` (`DLT_NULL`) crashes `suricata.exe` in `msvcrt.dll` (`0xc0000005`) as soon as a loopback packet arrives.
  - Use a real/virtual Ethernet adapter IP or Npcap GUID (e.g., `192.168.182.1` for VMware `VMnet1`, `192.168.150.1` for `VMnet8`, or your Wi-Fi/LAN IP) for live capture, or replay captured PCAPs offline via `-Mode replay -PcapPath tests\fixtures\sample_attack.pcap`.
- **Base MSI Config + `--include` Overrides**:
  - `start_suricata.ps1` passes Suricata's official `C:\Program Files\Suricata\suricata.yaml` with `--include config\suricata.yaml` so engine defaults (`magic-file`, `host`, `defrag`, `threading`) stay intact.
- **Checksum Validation Disabled (`checksum-checks: no`, `stream.checksum-validation: no`)**:
  - On Windows loopback and hardware-offloaded NICs, Npcap captures outgoing packets before Windows finalizes TCP/IP checksums. Without disabling Suricata's checksum validation, Suricata drops stream reassembly and floods `eve.json` with false invalid-checksum alerts.
- **`EXTERNAL_NET: "any"` for Local Lab Testing**:
  - When attacker and victim both reside in `HOME_NET` (such as `127.0.0.1 -> 127.0.0.1` or `192.168.56.10 -> 192.168.56.1`), `$EXTERNAL_NET` set to `!$HOME_NET` would silently fail to match lab rules. Setting `EXTERNAL_NET: "any"` ensures local lab rules trigger reliably.
- **Tuned `flow-timeouts` for ML Feature Extraction**:
  - Suricata writes `event_type: "flow"` records to `eve.json` only when a flow terminates or times out. Shorter lab timeouts (`tcp.new: 10`, `tcp.closed: 2`, `icmp.new: 5`) flush closed/half-open probe flows promptly so `ml_anomaly/` receives timely feature vectors.

## 3. Rendering & Validating Config
Use [start_suricata.ps1](file:///d:/CodeAlpha_SentinelIDS/scripts/start_suricata.ps1) (or render `config/suricata.yaml.template` to `config/suricata.yaml`) and always run:
```powershell
& "C:\Program Files\Suricata\suricata.exe" -c config\suricata.yaml -T
```
before live capture or PCAP replay.
