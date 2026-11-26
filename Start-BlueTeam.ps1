#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    One-shot entry point: harden + enable logging + install the monitor.

.DESCRIPTION
    Runs, in order:
      1. scripts\Invoke-BlueTeamHardening.ps1
      2. scripts\Enable-BlueTeamLogging.ps1
      3. scripts\BlueTeam-Monitor.ps1 -Install      (only with -Apply)

    Without -Apply everything runs in AUDIT mode and nothing changes.

.EXAMPLE
    .\Start-BlueTeam.ps1                                        # audit everything first
.EXAMPLE
    .\Start-BlueTeam.ps1 -Apply -SyslogServer 10.0.0.50         # workgroup / any network
.EXAMPLE
    .\Start-BlueTeam.ps1 -Apply -WefRole Collector              # on the log server (domain)
.EXAMPLE
    .\Start-BlueTeam.ps1 -Apply -WefRole Forwarder -CollectorFqdn logs01.corp.local -SyslogServer 10.0.0.50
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
