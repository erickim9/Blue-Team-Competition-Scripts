#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Turns on the telemetry a blue team needs and (optionally) centralizes it with
    Windows Event Forwarding (WEF).

.DESCRIPTION
    Local logging (always):
      * Advanced audit policy: logons, process creation (+ command line), scheduled tasks,
        services, account/group changes, policy changes, firewall rule changes, log clearing.
      * PowerShell script block, module and transcription logging.
      * Task Scheduler operational log and other useful channels enabled.
      * Bigger event logs so the red team cannot roll evidence out of them quickly.
      * A dedicated "BlueTeam" event log used by BlueTeam-Monitor.ps1 for alerts.
      * Optional Sysmon install (you supply Sysmon64.exe - nothing is downloaded).

    Centralized logging (choose one per host):
      -WefRole Collector   : this server receives events from all forwarders (ForwardedEvents log)
      -WefRole Forwarder   : this server pushes events to -CollectorFqdn
    WEF over HTTP/5985 uses Kerberos, so it needs a DOMAIN. For workgroup networks use the
    syslog alert path in BlueTeam-Monitor.ps1 / BlueTeam-Collector.ps1 instead.

    Nothing here blocks traffic or stops services. Forwarder setup restarts WinRM once
    (a couple of seconds).

.EXAMPLE
    .\Enable-BlueTeamLogging.ps1 -Apply
.EXAMPLE
    .\Enable-BlueTeamLogging.ps1 -Apply -WefRole Collector
.EXAMPLE
    .\Enable-BlueTeamLogging.ps1 -Apply -WefRole Forwarder -CollectorFqdn logs01.corp.local
.EXAMPLE
    .\Enable-BlueTeamLogging.ps1 -Apply -SysmonPath D:\tools\Sysmon64.exe
#>
[CmdletBinding()]
param(
    [switch]$Apply,
    [ValidateSet('None','Collector','Forwarder')][string]$WefRole = 'None',
    [string]$CollectorFqdn,
    [string]$SysmonPath,
    [string]$SysmonConfig = (Join-Path $PSScriptRoot '..\config\sysmon-blueteam.xml'),
    [int]$SecurityLogMB = 1024
)

$ErrorActionPreference = 'Continue'
. (Join-Path $PSScriptRoot '..\lib\BlueTeam.Common.ps1')
Assert-BTAdmin
Initialize-BTDirectories
if ($WefRole -eq 'Forwarder' -and -not $CollectorFqdn) { throw '-WefRole Forwarder requires -CollectorFqdn <collector FQDN>' }
$session = Start-BTSession -Name 'logging' -Apply:$Apply
$os = Get-BTOSInfo

# =====================================================================================
# 1. Advanced audit policy (GUIDs so it works on any OS language)
# =====================================================================================
Write-BT 'Advanced audit policy' -Level Head
$auditBackup = Join-Path $session 'auditpol-before.csv'
& auditpol /backup /file:$auditBackup | Out-Null
$audit = [ordered]@{
    '{0CCE9210-69AE-11D9-BED3-505054503030}' = @('Security State Change',            $true,  $true)
    '{0CCE9211-69AE-11D9-BED3-505054503030}' = @('Security System Extension (4697)', $true,  $true)
    '{0CCE9212-69AE-11D9-BED3-505054503030}' = @('System Integrity',                 $true,  $true)
    '{0CCE9214-69AE-11D9-BED3-505054503030}' = @('Other System Events',              $true,  $true)
    '{0CCE9215-69AE-11D9-BED3-505054503030}' = @('Logon (4624/4625)',                $true,  $true)
    '{0CCE9216-69AE-11D9-BED3-505054503030}' = @('Logoff',                           $true,  $false)
    '{0CCE9217-69AE-11D9-BED3-505054503030}' = @('Account Lockout',                  $false, $true)
    '{0CCE921B-69AE-11D9-BED3-505054503030}' = @('Special Logon (4672)',             $true,  $false)
    '{0CCE921C-69AE-11D9-BED3-505054503030}' = @('Other Logon/Logoff',               $true,  $true)
    '{0CCE9249-69AE-11D9-BED3-505054503030}' = @('Group Membership',                 $true,  $false)
    '{0CCE9227-69AE-11D9-BED3-505054503030}' = @('Other Object Access (sched tasks 4698-4702)', $true, $true)
    '{0CCE9224-69AE-11D9-BED3-505054503030}' = @('File Share',                       $true,  $true)
    '{0CCE9245-69AE-11D9-BED3-505054503030}' = @('Removable Storage',                $true,  $true)
    '{0CCE9228-69AE-11D9-BED3-505054503030}' = @('Sensitive Privilege Use',          $true,  $true)
    '{0CCE922B-69AE-11D9-BED3-505054503030}' = @('Process Creation (4688)',          $true,  $false)
    '{0CCE9248-69AE-11D9-BED3-505054503030}' = @('Plug and Play',                    $true,  $false)
    '{0CCE922F-69AE-11D9-BED3-505054503030}' = @('Audit Policy Change (4719)',       $true,  $true)
    '{0CCE9230-69AE-11D9-BED3-505054503030}' = @('Authentication Policy Change',     $true,  $true)
    '{0CCE9232-69AE-11D9-BED3-505054503030}' = @('MPSSVC Rule-Level (fw rules 4946-4948)', $true, $true)
    '{0CCE9234-69AE-11D9-BED3-505054503030}' = @('Other Policy Change',              $false, $true)
    '{0CCE9235-69AE-11D9-BED3-505054503030}' = @('User Account Management',          $true,  $true)
    '{0CCE9236-69AE-11D9-BED3-505054503030}' = @('Computer Account Management',      $true,  $true)
    '{0CCE9237-69AE-11D9-BED3-505054503030}' = @('Security Group Management',        $true,  $true)
    '{0CCE923A-69AE-11D9-BED3-505054503030}' = @('Other Account Management',         $true,  $true)
    '{0CCE923F-69AE-11D9-BED3-505054503030}' = @('Credential Validation',            $true,  $true)
}
if ($os.IsDC) {
    $audit['{0CCE9242-69AE-11D9-BED3-505054503030}'] = @('Kerberos Authentication Service', $true, $true)
    $audit['{0CCE9240-69AE-11D9-BED3-505054503030}'] = @('Kerberos Service Ticket Ops',      $true, $true)
    $audit['{0CCE923C-69AE-11D9-BED3-505054503030}'] = @('Directory Service Changes',        $true, $true)
    $audit['{0CCE923B-69AE-11D9-BED3-505054503030}'] = @('Directory Service Access',         $true, $true)
}
$auditCmds = @()
foreach ($g in $audit.Keys) {
    $d = $audit[$g]
    # Additive only: we enable success/failure where listed, and never turn anything OFF.
    $auditCmds += ,@($g, $d[0], $d[1], $d[2])
    Write-BT ("SET     {0,-45} success={1,-5} failure={2}" -f $d[0], $d[1], $d[2]) -Level Change
}
[void](Invoke-BTAction -Description 'Apply advanced audit policy (additive)' -Action {
    foreach ($c in $auditCmds) {
        if ($c[2]) { & auditpol /set /subcategory:"$($c[0])" /success:enable | Out-Null }
        if ($c[3]) { & auditpol /set /subcategory:"$($c[0])" /failure:enable | Out-Null }
    }
} -Undo @{ Kind='AuditPol'; File=$auditBackup })
Set-BTRegistry 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy' 1 -Reason 'Force advanced (subcategory) audit policy to win over legacy'
Set-BTRegistry 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled' 1 -Reason 'Include command line in process creation events (4688)'

# =====================================================================================
# 2. PowerShell logging
# =====================================================================================
Write-BT 'PowerShell logging' -Level Head
$ps = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
Set-BTRegistry "$ps\ScriptBlockLogging" 'EnableScriptBlockLogging' 1 -Reason 'Script block logging (4104)'
Set-BTRegistry "$ps\ModuleLogging" 'EnableModuleLogging' 1 -Reason 'Module logging (4103)'
Set-BTRegistry "$ps\ModuleLogging\ModuleNames" '*' '*' -Type String -Reason 'Module logging for all modules'
Set-BTRegistry "$ps\Transcription" 'EnableTranscripting' 1 -Reason 'PowerShell transcription'
Set-BTRegistry "$ps\Transcription" 'EnableInvocationHeader' 1 -Reason 'Transcription invocation headers'
Set-BTRegistry "$ps\Transcription" 'OutputDirectory' (Join-Path $script:BTRoot 'transcripts') -Type String -Reason 'Transcripts to C:\BlueTeam\transcripts'

# =====================================================================================
# 3. Event channels and sizes
# =====================================================================================
Write-BT 'Event log channels' -Level Head
$channels = [ordered]@{
    'Security'                                                   = $SecurityLogMB
    'System'                                                     = 256
    'Application'                                                = 256
    'Windows PowerShell'                                         = 256
    'Microsoft-Windows-PowerShell/Operational'                   = 512
    'Microsoft-Windows-TaskScheduler/Operational'                = 128
    'Microsoft-Windows-Windows Defender/Operational'             = 128
    'Microsoft-Windows-WMI-Activity/Operational'                 = 64
    'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' = 64
    'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational' = 64
    'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall' = 64
    'Microsoft-Windows-Bits-Client/Operational'                  = 64
    'Microsoft-Windows-WinRM/Operational'                        = 64
    'Microsoft-Windows-SMBServer/Security'                       = 64
    'Microsoft-Windows-CodeIntegrity/Operational'                = 64
    'Microsoft-Windows-Sysmon/Operational'                       = 512
}
foreach ($name in $channels.Keys) {
    $log = Get-WinEvent -ListLog $name -ErrorAction SilentlyContinue
    if (-not $log) { Write-BT "N/A     $name (not present)" -Level Skip; continue }
    $wantBytes = [int64]$channels[$name] * 1MB
    if ($log.IsEnabled -and $log.MaximumSizeInBytes -ge $wantBytes) { Write-BT "OK      $name ($([int]($log.MaximumSizeInBytes/1MB)) MB, enabled)" -Level Ok; continue }
    $oldSize = $log.MaximumSizeInBytes; $oldEnabled = $log.IsEnabled
    $newSize = [Math]::Max($oldSize, $wantBytes)
    $n = $name
    [void](Invoke-BTAction -Description "Log '$name': enabled, $([int]($newSize/1MB)) MB (was $([int]($oldSize/1MB)) MB, enabled=$oldEnabled)" `
        -Action ([scriptblock]::Create("& wevtutil sl `"$n`" /e:true /ms:$newSize /q:true | Out-Null")) `
        -Undo @{ Kind='EventLog'; Name=$name; OldMaxSize=$oldSize; OldEnabled=$oldEnabled })
}

# Dedicated alert log for BlueTeam-Monitor
if (-not [System.Diagnostics.EventLog]::SourceExists('BlueTeamMonitor')) {
    [void](Invoke-BTAction -Description "Create 'BlueTeam' event log (source BlueTeamMonitor) for alerts" -Action {
        New-EventLog -LogName 'BlueTeam' -Source 'BlueTeamMonitor' -ErrorAction Stop
        Limit-EventLog -LogName 'BlueTeam' -MaximumSize 64MB -OverflowAction OverwriteAsNeeded
    } -Undo @{ Kind='EventLogCreate'; Name='BlueTeam'; Source='BlueTeamMonitor' })
} else { Write-BT 'OK      BlueTeam event log exists' -Level Ok }

# =====================================================================================
# 4. Sysmon (optional, local binary only)
# =====================================================================================
if ($SysmonPath) {
    Write-BT 'Sysmon' -Level Head
    if (-not (Test-Path $SysmonPath)) { Write-BT "Sysmon binary not found at $SysmonPath" -Level Error }
    elseif (-not (Test-Path $SysmonConfig)) { Write-BT "Sysmon config not found at $SysmonConfig" -Level Error }
    else {
        $sig = Get-AuthenticodeSignature $SysmonPath
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'Microsoft') {
            Write-BT "Refusing to run $SysmonPath - not validly signed by Microsoft ($($sig.Status))" -Level Error
        } else {
            $cfg = (Resolve-Path $SysmonConfig).Path; $bin = (Resolve-Path $SysmonPath).Path
            $installed = Get-Service -Name 'Sysmon64','Sysmon' -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($installed) {
                [void](Invoke-BTAction -Description "Update Sysmon config ($cfg)" -Action ([scriptblock]::Create("& '$bin' -c '$cfg' | Out-Null")) -Undo @{ Kind='Note'; Text='Sysmon config updated; re-apply your old config manually if needed.' })
            } else {
                [void](Invoke-BTAction -Description "Install Sysmon with $cfg (accepts the Sysinternals EULA on your behalf)" -Action ([scriptblock]::Create("& '$bin' -accepteula -i '$cfg' | Out-Null")) -Undo @{ Kind='Sysmon'; Binary=$bin })
            }
        }
    }
} elseif (-not (Get-Service -Name 'Sysmon64','Sysmon' -ErrorAction SilentlyContinue)) {
    Add-BTFinding 'Logging' 'Sysmon is not installed.' 'Low' 'Copy Sysmon64.exe to the server and re-run with -SysmonPath <path>.'
}

# =====================================================================================
# 5. Windows Event Forwarding
# =====================================================================================
$subName = 'BlueTeam-Forwarded'
$queryXml = @'
<QueryList>
  <Query Id="0" Path="Security">
    <Select Path="Security">*[System[(EventID=1102 or EventID=4624 or EventID=4625 or EventID=4648 or EventID=4697 or EventID=4698 or EventID=4699 or EventID=4700 or EventID=4701 or EventID=4702 or EventID=4719 or EventID=4720 or EventID=4722 or EventID=4724 or EventID=4725 or EventID=4726 or EventID=4738 or EventID=4740)]]</Select>
    <Select Path="Security">*[System[(EventID=4728 or EventID=4732 or EventID=4756 or EventID=4729 or EventID=4733 or EventID=4757 or EventID=4688 or EventID=4946 or EventID=4947 or EventID=4948 or EventID=4950 or EventID=4768 or EventID=4769 or EventID=4771 or EventID=4776 or EventID=5140 or EventID=5145)]]</Select>
  </Query>
  <Query Id="1" Path="System">
    <Select Path="System">*[System[(EventID=104 or EventID=7034 or EventID=7036 or EventID=7040 or EventID=7045 or EventID=1074 or EventID=6005 or EventID=6006 or EventID=6008)]]</Select>
  </Query>
  <Query Id="2" Path="Microsoft-Windows-PowerShell/Operational">
    <Select Path="Microsoft-Windows-PowerShell/Operational">*[System[(EventID=4103 or EventID=4104)]]</Select>
  </Query>
  <Query Id="3" Path="Microsoft-Windows-TaskScheduler/Operational">
    <Select Path="Microsoft-Windows-TaskScheduler/Operational">*[System[(EventID=106 or EventID=140 or EventID=141 or EventID=200 or EventID=129)]]</Select>
  </Query>
  <Query Id="4" Path="Microsoft-Windows-Windows Defender/Operational">
    <Select Path="Microsoft-Windows-Windows Defender/Operational">*[System[(EventID=1006 or EventID=1007 or EventID=1116 or EventID=1117 or EventID=1121 or EventID=1122 or EventID=5001 or EventID=5004 or EventID=5007 or EventID=5010 or EventID=5012)]]</Select>
  </Query>
  <Query Id="5" Path="Microsoft-Windows-WMI-Activity/Operational">
    <Select Path="Microsoft-Windows-WMI-Activity/Operational">*[System[(EventID=5857 or EventID=5860 or EventID=5861)]]</Select>
  </Query>
  <Query Id="6" Path="Microsoft-Windows-TerminalServices-LocalSessionManager/Operational">
    <Select Path="Microsoft-Windows-TerminalServices-LocalSessionManager/Operational">*[System[(EventID=21 or EventID=22 or EventID=24 or EventID=25)]]</Select>
  </Query>
  <Query Id="7" Path="Microsoft-Windows-Sysmon/Operational">
    <Select Path="Microsoft-Windows-Sysmon/Operational">*</Select>
  </Query>
  <Query Id="8" Path="BlueTeam">
    <Select Path="BlueTeam">*</Select>
  </Query>
</QueryList>
'@

if ($WefRole -eq 'Collector') {
    Write-BT 'WEF collector' -Level Head
    $subXml = @"
<Subscription xmlns="http://schemas.microsoft.com/2006/03/windows/events/subscription">
  <SubscriptionId>$subName</SubscriptionId>
  <SubscriptionType>SourceInitiated</SubscriptionType>
  <Description>BlueTeam toolkit - security-relevant events from all forwarders</Description>
  <Enabled>true</Enabled>
  <Uri>http://schemas.microsoft.com/wbem/wsman/1/windows/EventLog</Uri>
  <ConfigurationMode>MinLatency</ConfigurationMode>
  <Query><![CDATA[$queryXml]]></Query>
  <ReadExistingEvents>false</ReadExistingEvents>
  <TransportName>HTTP</TransportName>
  <ContentFormat>RenderedText</ContentFormat>
  <Locale Language="en-US"/>
  <LogFile>ForwardedEvents</LogFile>
  <AllowedSourceNonDomainComputers></AllowedSourceNonDomainComputers>
  <AllowedSourceDomainComputers>O:NSG:BAD:P(A;;GA;;;DC)(A;;GA;;;DD)S:</AllowedSourceDomainComputers>
</Subscription>
"@
    $subFile = Join-Path $session 'wef-subscription.xml'
    Set-Content -Path $subFile -Value $subXml -Encoding UTF8
    $exists = $false
    & wecutil gs $subName 2>$null | Out-Null; if ($LASTEXITCODE -eq 0) { $exists = $true }
    [void](Invoke-BTAction -Description "Configure WEF collector + subscription '$subName' (ForwardedEvents)" -Action {
        & winrm quickconfig -quiet | Out-Null
        & wecutil qc /q | Out-Null
        if ($exists) { & wecutil ds $subName | Out-Null }
        & wecutil cs $subFile
        if ($LASTEXITCODE -ne 0) { throw "wecutil cs failed ($LASTEXITCODE)" }
        & wevtutil sl ForwardedEvents /ms:1073741824 | Out-Null
    } -Undo @{ Kind='WefSubscription'; Name=$subName })
    $fqdn = ([System.Net.Dns]::GetHostEntry($env:COMPUTERNAME)).HostName
    Write-BT "Point forwarders at: -WefRole Forwarder -CollectorFqdn $fqdn" -Level Info
    Write-BT "View events: Event Viewer > Windows Logs > Forwarded Events, or  .\BlueTeam-Collector.ps1 -ShowForwarded" -Level Info
}

if ($WefRole -eq 'Forwarder') {
    Write-BT 'WEF forwarder' -Level Head
    $smKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'
    Set-BTRegistry $smKey '1' "Server=http://$($CollectorFqdn):5985/wsman/SubscriptionManager/WEC,Refresh=60" -Type String -Reason "Forward events to $CollectorFqdn"

    # NETWORK SERVICE (runs the forwarder) must be able to read the Security log
    $elr = (New-Object Security.Principal.SecurityIdentifier('S-1-5-32-573')).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
    $ns  = (New-Object Security.Principal.SecurityIdentifier('S-1-5-20')).Translate([Security.Principal.NTAccount]).Value
    $members = & net localgroup "$elr" 2>$null
    if (-not ($members -match [regex]::Escape($ns.Split('\')[-1]))) {
        [void](Invoke-BTAction -Description "Add $ns to '$elr'" -Action ([scriptblock]::Create("& net localgroup `"$elr`" `"$ns`" /add | Out-Null")) -Undo @{ Kind='Command'; Undo="& net localgroup `"$elr`" `"$ns`" /delete | Out-Null" })
    } else { Write-BT "OK      $ns already in $elr" -Level Ok }
    $ca = ((& wevtutil gl Security) | Where-Object { $_ -match '^\s*channelAccess:' }) -replace '^\s*channelAccess:\s*', ''
    if ($ca -and $ca -notmatch 'S-1-5-20') {
        $newCa = "$ca(A;;0x1;;;S-1-5-20)"
        [void](Invoke-BTAction -Description 'Grant NETWORK SERVICE read on the Security channel' -Action ([scriptblock]::Create("& wevtutil sl Security `"/ca:$newCa`" | Out-Null")) -Undo @{ Kind='ChannelAccess'; Name='Security'; Old=$ca })
    }
    [void](Invoke-BTAction -Description 'Ensure WinRM is running and refresh forwarding (brief WinRM restart)' -Action {
        Set-Service WinRM -StartupType Automatic
        & winrm quickconfig -quiet | Out-Null
        Restart-Service WinRM -Force
    } -Undo @{ Kind='Note'; Text='WinRM was started/restarted.' })
    Write-BT 'Check status on the collector: wecutil gr BlueTeam-Forwarded' -Level Info
}

Stop-BTSession
