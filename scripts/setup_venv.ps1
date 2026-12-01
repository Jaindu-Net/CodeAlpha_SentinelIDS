<#
.SYNOPSIS
Creates or updates the SentinelIDS Python virtual environment (.venv) and installs dependencies.
#>
[CmdletBinding()]
param(
    [string]$PythonExe = "python",
    [switch]$UpgradePip
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$VenvDir = Join-Path $ProjectRoot ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
$Requirements = Join-Path $ProjectRoot "requirements.txt"

if (-not (Test-Path $Requirements)) {
    throw "requirements.txt not found at $Requirements"
}

$VersionOutput = & $PythonExe --version 2>&1
Write-Host "[SentinelIDS] Using interpreter: $VersionOutput"

$VersionParts = & $PythonExe -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')"
$MajorMinor = [version]$VersionParts
if ($MajorMinor -lt [version]"3.11") {
    throw "Python 3.11+ is required, found $VersionParts"
}

if (-not (Test-Path $VenvPython)) {
    Write-Host "[SentinelIDS] Creating virtual environment at $VenvDir ..."
    & $PythonExe -m venv $VenvDir
}

if ($UpgradePip) {
    Write-Host "[SentinelIDS] Upgrading pip..."
    & $VenvPython -m pip install --upgrade pip
}

Write-Host "[SentinelIDS] Installing Python dependencies from requirements.txt ..."
& $VenvPython -m pip install -r $Requirements

Write-Host "[SentinelIDS] Virtual environment ready: $VenvPython"
