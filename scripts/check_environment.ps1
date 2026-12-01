<#
.SYNOPSIS
Checks Windows 10/11 environment readiness for SentinelIDS (Admin, Npcap, Suricata, Python venv).
#>
[CmdletBinding()]
param(
    [string]$SuricataExe = "C:\Program Files\Suricata\suricata.exe",
    [string]$SuricataConfig = ""
)

$ErrorActionPreference = "Continue"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($SuricataConfig)) {
    $SuricataConfig = Join-Path $ProjectRoot "config\suricata.yaml"
}

Write-Host "=== SentinelIDS Environment Check ===" -ForegroundColor Cyan

# 1. Administrator status
$Principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$IsAdmin = $Principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Host ("[{0}] Administrator Privileges: {1}" -f $(if ($IsAdmin) { "PASS" } else { "WARN" }), $IsAdmin)

# 2. Python 3.11+ & .venv
$VenvPython = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
$PyCmd = if (Test-Path $VenvPython) { $VenvPython } else { "python" }
try {
    $PyVer = & $PyCmd -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}')"
    $PyOk = ([version]($PyVer -replace '^(\d+\.\d+).*','$1')) -ge [version]"3.11"
    Write-Host ("[{0}] Python ({1}): {2}" -f $(if ($PyOk) { "PASS" } else { "FAIL" }), $PyCmd, $PyVer)
} catch {
    Write-Host "[FAIL] Python 3.11+ not found." -ForegroundColor Red
}

# 3. Npcap driver & service
$NpcapDll = Test-Path "C:\Windows\System32\Npcap\wpcap.dll"
$NpcapSvc = Get-Service -Name "npcap" -ErrorAction SilentlyContinue
$NpcapRunning = $NpcapSvc -and ($NpcapSvc.Status -eq "Running")
Write-Host ("[{0}] Npcap wpcap.dll Present: {1}" -f $(if ($NpcapDll) { "PASS" } else { "FAIL" }), $NpcapDll)
Write-Host ("[{0}] Npcap Service Status: {1}" -f $(if ($NpcapRunning) { "PASS" } else { "WARN" }), $(if ($NpcapSvc) { $NpcapSvc.Status } else { "Not found" }))

# 4. Suricata MSI binary & config test
$SuricataExists = Test-Path $SuricataExe
if (-not $SuricataExists) {
    $FoundCmd = Get-Command suricata -ErrorAction SilentlyContinue
    if ($FoundCmd) {
        $SuricataExe = $FoundCmd.Source
        $SuricataExists = $true
    }
}
Write-Host ("[{0}] Suricata Binary: {1}" -f $(if ($SuricataExists) { "PASS" } else { "FAIL" }), $SuricataExe)

if ($SuricataExists) {
    $VerLine = (& $SuricataExe -V 2>&1 | Where-Object { $_ -match 'Suricata version' } | Select-Object -First 1)
    Write-Host "      Version: $VerLine"

    $SuricataDir = Split-Path -Parent $SuricataExe
    $BaseYaml = Join-Path $SuricataDir "suricata.yaml"
    if (Test-Path $SuricataConfig) {
        Write-Host "[INFO] Validating Suricata config with -T: $SuricataConfig"
        if (Test-Path $BaseYaml) {
            & $SuricataExe -c $BaseYaml --include $SuricataConfig -T
        } else {
            & $SuricataExe -c $SuricataConfig -T
        }
        if ($LASTEXITCODE -eq 0) {
            Write-Host "[PASS] suricata -T configuration valid." -ForegroundColor Green
        } else {
            Write-Host "[FAIL] suricata -T returned exit code $LASTEXITCODE" -ForegroundColor Red
        }
    } else {
        Write-Host "[WARN] Rendered config not found yet: $SuricataConfig (run scripts/start_suricata.ps1 -RenderOnly)"
    }
} else {
    Write-Host "[ACTION] Download and install the 64-bit Suricata Windows MSI from https://suricata.io/download/" -ForegroundColor Yellow
}

# 5. Nmap & Npcap interfaces
$NmapCmd = Get-Command nmap -ErrorAction SilentlyContinue
Write-Host ("[{0}] Nmap Available (for lab scans): {1}" -f $(if ($NmapCmd) { "PASS" } else { "INFO" }), $(if ($NmapCmd) { $NmapCmd.Source } else { "Not found (Python fallback available)" }))
if ($NmapCmd) {
    Write-Host "      Npcap interfaces (from nmap --iflist):"
    & $NmapCmd.Source --iflist 2>&1 | Select-String -Pattern "\\Device\\NPF_" | ForEach-Object {
        Write-Host "        $_"
    }
}
