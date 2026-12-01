# Windows 10/11 Setup Guide: Npcap & Suricata MSI

## 1. Install Npcap
1. Download Npcap from https://npcap.com/ (note: Nmap installs Npcap, so verify your installed options).
2. During installation, check:
   - **Install Npcap in WinPcap API-compatible Mode** (`WinPcapCompatible = 1`)
   - **Support loopback traffic (`Npcap Loopback Adapter`)** if testing on `127.0.0.1`
   - Leave **Restrict Npcap driver's access to Administrators only** unchecked if running Suricata from standard user sessions (`AdminOnly = 0`).

## 2. Install Suricata via Official Windows MSI
1. Download the signed 64-bit Windows MSI from https://suricata.io/download/ (tested against `Suricata-8.0.8-1-64bit.msi`, no source builds required).
2. Run the MSI from an **Administrator PowerShell** prompt (or double-click and approve UAC):
   ```powershell
   msiexec /i "$env:TEMP\Suricata-8.0.8-1-64bit.msi" /passive /norestart
   ```
3. Verify installation and list Npcap capture interfaces:
   ```powershell
   & "C:\Program Files\Suricata\suricata.exe" -V
   powershell -ExecutionPolicy Bypass -File scripts\check_environment.ps1
   ```

## 3. Configure & Validate SentinelIDS
1. Create the Python 3.11+ virtual environment:
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\setup_venv.ps1
   ```
2. Render `config\suricata.yaml` overrides and validate rules (`suricata -T`):
   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\start_suricata.ps1 -Mode test
   powershell -ExecutionPolicy Bypass -File scripts\check_environment.ps1
   ```

## 4. Running Live Capture vs. Offline PCAP Replay
> **Important Windows Suricata 8.0.8 Note:** Capturing directly on `\Device\NPF_Loopback` (`DLT_NULL`) triggers a crash in `msvcrt.dll` (`0xc0000005`) on arrival of the first loopback packet. Use a VM/LAN Ethernet adapter IP (e.g., `192.168.182.1` on VMware `VMnet1` or your LAN adapter IP) for live capture, or replay PCAPs offline via `-Mode replay`.

- **Live VM / LAN capture** (substitute your adapter IP or Npcap GUID from `check_environment.ps1`):
  ```powershell
  powershell -ExecutionPolicy Bypass -File scripts\start_suricata.ps1 -Mode live -Interface "192.168.182.1"
  ```
- **Offline PCAP replay** (verified against `tests\fixtures\sample_attack.pcap` triggering all 8 rules):
  ```powershell
  powershell -ExecutionPolicy Bypass -File scripts\start_suricata.ps1 -Mode replay -PcapPath tests\fixtures\sample_attack.pcap
  .\.venv\Scripts\python.exe sentinel.py run --mode replay --eve logs\eve.json
  ```
