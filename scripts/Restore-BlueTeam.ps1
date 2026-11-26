#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Reverts changes made by Invoke-BlueTeamHardening.ps1 / Enable-BlueTeamLogging.ps1.

.DESCRIPTION
    Reads <backup>\changes.json and undoes each applied change in reverse order.
    Use it if a scored service breaks after hardening.

.EXAMPLE
    .\Restore-BlueTeam.ps1 -List                       # show backup sessions
.EXAMPLE
    .\Restore-BlueTeam.ps1                             # undo the most recent -Apply session
.EXAMPLE
    .\Restore-BlueTeam.ps1 -BackupPath C:\BlueTeam\backups\20261126-101500-harden-apply -Only Service
.EXAMPLE
    .\Restore-BlueTeam.ps1 -BackupPath <dir> -RestoreFirewallPolicy   # full firewall import
#>
[CmdletBinding()]
param(
    [string]$BackupPath,
    [switch]$List,
    # Only undo these kinds (Registry, RegistryRemove, Service, SmbServer, FirewallRule, FirewallProfile, ...)
    [string[]]$Only,
    # Import the complete firewall policy exported before hardening (overwrites ALL rules)
    [switch]$RestoreFirewallPolicy
)

$ErrorActionPreference = 'Continue'
. (Join-Path $PSScriptRoot '..\lib\BlueTeam.Common.ps1')
Assert-BTAdmin
$backups = Join-Path $script:BTRoot 'backups'

if ($List) {
    Get-ChildItem $backups -Directory -ErrorAction SilentlyContinue | Sort-Object Name | ForEach-Object {
        $n = 0; $f = Join-Path $_.FullName 'changes.json'
        if (Test-Path $f) { $n = @(Get-Content $f -Raw | ConvertFrom-Json | ForEach-Object { $_ } | Where-Object { $_.Applied }).Count }
        Write-Host ("{0,-45} {1,4} change(s)" -f $_.Name, $n)
    }
    return
}

if (-not $BackupPath) {
    $latest = Get-ChildItem $backups -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '-apply$' } | Sort-Object Name | Select-Object -Last 1
    if (-not $latest) { throw "No -Apply backup sessions found in $backups" }
    $BackupPath = $latest.FullName
}
$file = Join-Path $BackupPath 'changes.json'
if (-not (Test-Path $file)) { throw "No changes.json in $BackupPath" }
# PS 5.1 emits a JSON array as ONE pipeline object - ForEach-Object unrolls it
$changes = @(Get-Content $file -Raw | ConvertFrom-Json | ForEach-Object { $_ } | Where-Object { $_.Applied })
[array]::Reverse($changes)
if ($Only) { $changes = @($changes | Where-Object { $Only -contains $_.Kind }) }

Write-BT "Restoring $($changes.Count) change(s) from $BackupPath" -Level Head

function ConvertTo-RegValue($v, [string]$type) {
    switch ($type) {
        'Binary'      { return [byte[]]@($v) }
        'MultiString' { return [string[]]@($v) }
        'DWord'       { return [int]$v }
        'QWord'       { return [long]$v }
        default       { return [string]$v }
    }
}

foreach ($c in $changes) {
    try {
        switch ($c.Kind) {
            'Registry' {
                if ($c.OldExists) {
                    New-ItemProperty -Path $c.Path -Name $c.Name -Value (ConvertTo-RegValue $c.OldValue $c.OldType) -PropertyType $c.OldType -Force | Out-Null
                    Write-BT "Registry $($c.Path)\$($c.Name) -> $($c.OldValue)" -Level Ok
                } else {
                    Remove-ItemProperty -Path $c.Path -Name $c.Name -ErrorAction SilentlyContinue
                    Write-BT "Registry $($c.Path)\$($c.Name) removed (was not set)" -Level Ok
                }
            }
            'RegistryRemove' {
                if (-not (Test-Path $c.Path)) { New-Item -Path $c.Path -Force | Out-Null }
                New-ItemProperty -Path $c.Path -Name $c.Name -Value (ConvertTo-RegValue $c.OldValue $c.OldType) -PropertyType $c.OldType -Force | Out-Null
                Write-BT "Registry $($c.Path)\$($c.Name) restored" -Level Ok
            }
            'Service' {
                $st = if ($c.OldStartType -in 'Boot','System') { 'Manual' } else { $c.OldStartType }
                Set-Service -Name $c.Name -StartupType $st
                if ($c.OldStatus -eq 'Running') { Start-Service -Name $c.Name -ErrorAction SilentlyContinue }
                Write-BT "Service $($c.Name) -> $st / $($c.OldStatus)" -Level Ok
            }
            'SmbServer' {
                $p = @{ $c.Name = [bool]$c.OldValue; Force = $true; Confirm = $false }
                Set-SmbServerConfiguration @p
                Write-BT "SMB $($c.Name) -> $($c.OldValue)" -Level Ok
            }
            'NetBIOS' {
                Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "Index=$($c.Index)" | Invoke-CimMethod -MethodName SetTcpipNetbios -Arguments @{ TcpipNetbiosOptions = [uint32]$c.OldValue } | Out-Null
                Write-BT "NetBIOS on adapter $($c.Index) -> $($c.OldValue)" -Level Ok
            }
            'FirewallRule'    { Remove-NetFirewallRule -Name $c.Name -ErrorAction SilentlyContinue; Write-BT "Firewall rule $($c.Name) removed" -Level Ok }
            'FirewallProfile' { Set-NetFirewallProfile -Name $c.Name -Enabled ([bool]$c.OldEnabled); Write-BT "Firewall profile $($c.Name) Enabled -> $($c.OldEnabled)" -Level Ok }
            'FirewallLog' {
                $lb = if ($c.LogBlocked -eq 'True') { 'True' } elseif ($c.LogBlocked -eq 'False') { 'False' } else { 'NotConfigured' }
                $la = if ($c.LogAllowed -eq 'True') { 'True' } elseif ($c.LogAllowed -eq 'False') { 'False' } else { 'NotConfigured' }
                Set-NetFirewallProfile -Name $c.Name -LogBlocked $lb -LogAllowed $la -LogMaxSizeKilobytes $c.LogMaxSizeKilobytes -LogFileName $c.LogFileName
                Write-BT "Firewall logging for $($c.Name) restored" -Level Ok
            }
            'Feature'      { Install-WindowsFeature -Name $c.Name | Out-Null; Write-BT "Feature $($c.Name) re-installed" -Level Ok }
            'Command'      { Invoke-Expression $c.Undo; Write-BT "Ran: $($c.Undo)" -Level Ok }
            'MpPreference' { $p = @{ $c.Name = $c.OldValue }; Set-MpPreference @p; Write-BT "Defender $($c.Name) -> $($c.OldValue)" -Level Ok }
            'AsrRule'      { Remove-MpPreference -AttackSurfaceReductionRules_Ids $c.Id; Write-BT "ASR rule $($c.Id) removed" -Level Ok }
            'MpExclusion'  { $p = @{ $c.Type = $c.Value }; Add-MpPreference @p; Write-BT "Defender $($c.Type) '$($c.Value)' re-added" -Level Ok }
            'AuditPol'     { & auditpol /restore /file:"$($c.File)" | Out-Null; Write-BT "Audit policy restored from $($c.File)" -Level Ok }
            'EventLog'     { & wevtutil sl "$($c.Name)" /ms:$($c.OldMaxSize) /e:$("$($c.OldEnabled)".ToLower()) /q:true | Out-Null; Write-BT "Log $($c.Name) -> $([int]($c.OldMaxSize/1MB)) MB enabled=$($c.OldEnabled)" -Level Ok }
            'EventLogCreate' { Write-BT "Keeping 'BlueTeam' event log (remove with: Remove-EventLog -LogName BlueTeam)" -Level Skip }
            'ChannelAccess' { & wevtutil sl "$($c.Name)" "/ca:$($c.Old)" | Out-Null; Write-BT "Channel access on $($c.Name) restored" -Level Ok }
            'WefSubscription' { & wecutil ds "$($c.Name)" | Out-Null; Write-BT "WEF subscription $($c.Name) deleted" -Level Ok }
            'Sysmon'       { & "$($c.Binary)" -u | Out-Null; Write-BT 'Sysmon uninstalled' -Level Ok }
            'Note'         { Write-BT "Note: $($c.Text)" -Level Skip }
            default        { Write-BT "Unknown change kind '$($c.Kind)' - skipped" -Level Warn }
        }
    } catch {
        Write-BT "Failed to undo $($c.Kind) $($c.Name)$($c.Path): $($_.Exception.Message)" -Level Error
    }
}

if ($RestoreFirewallPolicy) {
    $wfw = Join-Path $BackupPath 'firewall-policy.wfw'
    if (Test-Path $wfw) { & netsh advfirewall import "$wfw" | Out-Null; Write-BT "Firewall policy imported from $wfw" -Level Ok }
    else { Write-BT "No firewall-policy.wfw in $BackupPath" -Level Warn }
}
Write-BT 'Restore complete. Some settings (LSA, TLS, UAC) need a reboot to fully revert.' -Level Head
