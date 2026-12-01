<#
.SYNOPSIS
Starts the SentinelIDS pipeline (live correlation + honeypot + dry-run response) and Streamlit dashboard.
#>
[CmdletBinding()]
param(
    [switch]$NoHoneypot,
    [switch]$EnableActiveResponse,
    [int]$DashboardPort = 8501
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$VenvPython = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
$StreamlitExe = Join-Path $ProjectRoot ".venv\Scripts\streamlit.exe"

if (-not (Test-Path $VenvPython)) {
    throw "Virtual environment missing. Run scripts/setup_venv.ps1 first."
}

$PipelineArgs = @("sentinel.py", "run", "--mode", "live")
if ($NoHoneypot) { $PipelineArgs += "--no-honeypot" }
if ($EnableActiveResponse) { $PipelineArgs += "--enable-active-response" }

Write-Host "[SentinelIDS] Starting Streamlit dashboard on http://127.0.0.1:$DashboardPort ..." -ForegroundColor Cyan
$DashProc = Start-Process -FilePath $StreamlitExe `
    -ArgumentList @("run", "dashboard\app.py", "--server.port", "$DashboardPort", "--server.address", "127.0.0.1") `
    -WorkingDirectory $ProjectRoot -PassThru

Write-Host "[SentinelIDS] Starting unified detection pipeline (Ctrl+C to stop)..." -ForegroundColor Green
try {
    Push-Location $ProjectRoot
    & $VenvPython @PipelineArgs
} finally {
    Pop-Location
    if ($DashProc -and -not $DashProc.HasExited) {
        Stop-Process -Id $DashProc.Id -Force -ErrorAction SilentlyContinue
    }
}
