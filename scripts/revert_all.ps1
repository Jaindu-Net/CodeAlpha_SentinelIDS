<#
.SYNOPSIS
Emergency Kill Switch for SentinelIDS: reverts all automated session blocks and verifies zero rules remain.
#>
[CmdletBinding()]
param(
    [string]$SessionId = "",
    [switch]$AllSessions,
    [switch]$LiveSweep
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$VenvPython = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
$PyCmd = if (Test-Path $VenvPython) { $VenvPython } else { "python" }

$ArgsList = @("-m", "response.revert_all")
if ($AllSessions) {
    $ArgsList += "--all-sessions"
} elseif (-not [string]::IsNullOrWhiteSpace($SessionId)) {
    $ArgsList += @("--session-id", $SessionId)
}
if ($LiveSweep) {
    $ArgsList += "--live"
}

Write-Host "[SentinelIDS Kill Switch] Reverting audited response rules..." -ForegroundColor Yellow
& $PyCmd @ArgsList

if ($LiveSweep) {
    $GroupRules = Get-NetFirewallRule -Group "SentinelIDS" -ErrorAction SilentlyContinue
    if ($GroupRules) {
        Write-Host "[SentinelIDS Kill Switch] Sweeping remaining SentinelIDS firewall group rules..." -ForegroundColor Yellow
        $GroupRules | Remove-NetFirewallRule
    }
    $Check = Get-NetFirewallRule -Group "SentinelIDS" -ErrorAction SilentlyContinue
    if (-not $Check) {
        Write-Host "[PASS] Zero active SentinelIDS Windows Firewall rules remain." -ForegroundColor Green
    } else {
        Write-Host "[WARN] Some firewall rules could not be removed (ensure Admin privileges)." -ForegroundColor Red
        exit 1
    }
}
