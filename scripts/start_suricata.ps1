<#
.SYNOPSIS
Renders config/suricata.yaml from template and launches Suricata (live capture, -T check, or PCAP replay).
#>
[CmdletBinding()]
param(
    [ValidateSet("live", "replay", "test")]
    [string]$Mode = "test",
    [string]$Interface = "192.168.182.1",
    [string]$PcapPath = "",
    [string]$SuricataExe = "C:\Program Files\Suricata\suricata.exe",
    [switch]$RenderOnly
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$TemplatePath = Join-Path $ProjectRoot "config\suricata.yaml.template"
$RenderedPath = Join-Path $ProjectRoot "config\suricata.yaml"
$LogsDir = Join-Path $ProjectRoot "logs"
$RulesDir = Join-Path $ProjectRoot "rules"

New-Item -ItemType Directory -Force -Path $LogsDir | Out-Null
New-Item -ItemType Directory -Force -Path $RulesDir | Out-Null

$SuricataDir = Split-Path -Parent $SuricataExe
$BaseMsiYaml = Join-Path $SuricataDir "suricata.yaml"
$DefaultClass = Join-Path $SuricataDir "classification.config"
$DefaultRef = Join-Path $SuricataDir "reference.config"
$LocalClass = Join-Path $ProjectRoot "config\classification.config"
$LocalRef = Join-Path $ProjectRoot "config\reference.config"
$LocalThreshold = Join-Path $ProjectRoot "config\threshold.config"

$ClassFile = if (Test-Path $DefaultClass) { $DefaultClass } else { $LocalClass }
$RefFile = if (Test-Path $DefaultRef) { $DefaultRef } else { $LocalRef }

$Template = Get-Content -Raw -Encoding UTF8 $TemplatePath
$Rendered = $Template `
    -replace '\{\{HOME_NET\}\}', '[127.0.0.1/32,192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]' `
    -replace '\{\{LOGS_DIR\}\}', ($LogsDir -replace '\\', '/') `
    -replace '\{\{CAPTURE_INTERFACE\}\}', ($Interface -replace '\\', '\\') `
    -replace '\{\{RULES_DIR\}\}', ($RulesDir -replace '\\', '/') `
    -replace '\{\{CLASSIFICATION_FILE\}\}', ($ClassFile -replace '\\', '/') `
    -replace '\{\{REFERENCE_FILE\}\}', ($RefFile -replace '\\', '/') `
    -replace '\{\{THRESHOLD_FILE\}\}', ($LocalThreshold -replace '\\', '/')

[System.IO.File]::WriteAllText($RenderedPath, $Rendered, [System.Text.UTF8Encoding]::new($false))
Write-Host "[SentinelIDS] Rendered Suricata overrides: $RenderedPath"

if ($RenderOnly) {
    exit 0
}

if (-not (Test-Path $SuricataExe)) {
    throw "Suricata executable not found at $SuricataExe. Install official Windows MSI first."
}

$ConfigArgs = if (Test-Path $BaseMsiYaml) {
    @("-c", $BaseMsiYaml, "--include", $RenderedPath)
} else {
    @("-c", $RenderedPath)
}

if ($Mode -eq "test") {
    & $SuricataExe @ConfigArgs -T
    exit $LASTEXITCODE
}

if ($Mode -eq "replay") {
    if ([string]::IsNullOrWhiteSpace($PcapPath) -or -not (Test-Path $PcapPath)) {
        throw "Replay mode requires a valid -PcapPath file."
    }
    Write-Host "[SentinelIDS] Replaying PCAP: $PcapPath"
    & $SuricataExe @ConfigArgs -r $PcapPath -l $LogsDir -k none
    exit $LASTEXITCODE
}

if ($Interface -match 'NPF_Loopback|^127\.0\.0\.1$') {
    Write-Warning "Suricata 8.0.8 on Windows crashes in msvcrt.dll when capturing DLT_NULL loopback packets. Prefer a VMware/LAN adapter IP (e.g. 192.168.182.1) or -Mode replay -PcapPath tests\fixtures\sample_attack.pcap."
}
Write-Host "[SentinelIDS] Starting live Suricata capture on $Interface ..."
& $SuricataExe @ConfigArgs -i $Interface -l $LogsDir -k none
