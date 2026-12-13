#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Runs hardening, then logging, then installs the monitor.

.DESCRIPTION
    Without -Apply everything runs in audit mode and nothing changes (it runs a
    one-off hunt instead of installing the monitor).

.EXAMPLE
    .\Start-BlueTeam.ps1
.EXAMPLE
    .\Start-BlueTeam.ps1 -Apply -SyslogServer 10.0.0.50
.EXAMPLE
    .\Start-BlueTeam.ps1 -Apply -WefRole Forwarder -CollectorFqdn logs01.corp.local
#>
[CmdletBinding()]
param(
    [switch]$Apply,
    [ValidateSet('None','Collector','Forwarder')][string]$WefRole = 'None',
    [string]$CollectorFqdn,
    [string]$SyslogServer,
    [int]$SyslogPort = 514,
    [string]$SysmonPath,
    [string[]]$ExcludeServices = @(),
    [switch]$SkipHardening,
    [switch]$SkipLogging,
    [switch]$SkipMonitor
)

$ErrorActionPreference = 'Continue'
$here = Join-Path $PSScriptRoot 'scripts'
Get-ChildItem -Path $PSScriptRoot -Recurse -Include *.ps1 | Unblock-File -ErrorAction SilentlyContinue

if (-not $SkipHardening) {
    & (Join-Path $here 'Invoke-BlueTeamHardening.ps1') -Apply:$Apply -ExcludeServices $ExcludeServices
}
if (-not $SkipLogging) {
    $p = @{ Apply = $Apply; WefRole = $WefRole }
    if ($CollectorFqdn) { $p.CollectorFqdn = $CollectorFqdn }
    if ($SysmonPath)    { $p.SysmonPath = $SysmonPath }
    & (Join-Path $here 'Enable-BlueTeamLogging.ps1') @p
}
if (-not $SkipMonitor) {
    if ($Apply) {
        $m = @{ Install = $true }
        if ($SyslogServer) { $m.SyslogServer = $SyslogServer; $m.SyslogPort = $SyslogPort }
        & (Join-Path $here 'BlueTeam-Monitor.ps1') @m
    } else {
        Write-Host "`n[*] Audit mode: running a one-off threat hunt instead of installing the monitor." -ForegroundColor Gray
        & (Join-Path $here 'BlueTeam-Monitor.ps1') -Hunt
    }
}
if (-not $Apply) { Write-Host "`n[!] Nothing was changed. Review the output above, then re-run with -Apply." -ForegroundColor Yellow }
