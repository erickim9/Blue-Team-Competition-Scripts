#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Detection engine: watches event logs and system state for red-team activity.

.DESCRIPTION
    Two detection layers, run every couple of minutes:

    1. EVENT RULES - new events since the last run in Security, System, PowerShell,
       Task Scheduler, Defender, WMI, RDP and Sysmon logs (log clearing, new services,
       scheduled-task creation/changes, new users, admin group adds, brute force,
       suspicious command lines, Defender tampering, WMI persistence ...).

    2. STATE DIFF - compares a snapshot with the previous one and alerts on changes to:
       scheduled tasks (incl. "hidden" tasks with the SD value removed), services,
       listening ports, local Administrators, Run keys / Winlogon / IFEO, startup folders,
       WMI subscriptions, Defender exclusions/real-time status, firewall profile state,
       SMB shares and accessibility-binary hashes.
       Every NEW or CHANGED scheduled task is also scored with heuristics (LOLBins,
       encoded commands, user-writable paths, high-frequency triggers, SYSTEM principal...).

    Alerts go to:
      * the "BlueTeam" event log (forwarded by WEF if configured)
      * C:\BlueTeam\alerts\alerts.jsonl  (and alerts.log, human-readable)
      * the console (in -Watch mode)
      * a syslog server (-SyslogServer) such as BlueTeam-Collector.ps1, Splunk, Graylog, Wazuh

    The monitor never kills processes, deletes tasks or blocks anything: it only reports.

.EXAMPLE
    .\BlueTeam-Monitor.ps1 -Hunt                 # one-off sweep of existing persistence
.EXAMPLE
    .\BlueTeam-Monitor.ps1 -Watch                # live console, refresh every 30s
.EXAMPLE
    .\BlueTeam-Monitor.ps1 -Install -SyslogServer 10.0.0.50     # scheduled task every 2 min
.EXAMPLE
    .\BlueTeam-Monitor.ps1 -Uninstall
#>
[CmdletBinding(DefaultParameterSetName='Once')]
param(
    [Parameter(ParameterSetName='Install')][switch]$Install,
    [Parameter(ParameterSetName='Uninstall')][switch]$Uninstall,
    [Parameter(ParameterSetName='Watch')][switch]$Watch,
    [Parameter(ParameterSetName='Hunt')][switch]$Hunt,
    [Parameter(ParameterSetName='Once')][switch]$Once,

    [Parameter(ParameterSetName='Install')][Parameter(ParameterSetName='Watch')][Parameter(ParameterSetName='Once')]
    [string]$SyslogServer,
    [Parameter(ParameterSetName='Install')][Parameter(ParameterSetName='Watch')][Parameter(ParameterSetName='Once')]
    [int]$SyslogPort = 514,

    [Parameter(ParameterSetName='Install')][int]$IntervalMinutes = 2,
    [Parameter(ParameterSetName='Watch')][int]$WatchSeconds = 30,
    [int]$FailedLogonThreshold = 10,
    # Lookback for the very first run
    [int]$InitialLookbackMinutes = 30
)

$ErrorActionPreference = 'Continue'
. (Join-Path $PSScriptRoot '..\lib\BlueTeam.Common.ps1')
Assert-BTAdmin
Initialize-BTDirectories

$StateDir   = Join-Path $script:BTRoot 'state'
$AlertDir   = Join-Path $script:BTRoot 'alerts'
$ConfigFile = Join-Path $StateDir 'monitor-config.json'
$TaskName   = 'BlueTeam-Monitor'
$script:Interactive = $false
$script:AlertCount  = 0

# ------------------------------------------------------------------ configuration
$cfg = [ordered]@{ SyslogServer=$null; SyslogPort=514 }
if (Test-Path $ConfigFile) {
    try { $j = Get-Content $ConfigFile -Raw | ConvertFrom-Json; $cfg.SyslogServer = $j.SyslogServer; $cfg.SyslogPort = [int]$j.SyslogPort } catch {}
}
if ($PSBoundParameters.ContainsKey('SyslogServer')) { $cfg.SyslogServer = $SyslogServer; $cfg.SyslogPort = $SyslogPort }

# ------------------------------------------------------------------ alert output
$SevEventId = @{ Info=1000; Low=1100; Medium=2000; High=3000; Critical=4000 }
$SevSyslog  = @{ Info=6; Low=5; Medium=4; High=3; Critical=2 }   # syslog severity
$SevColor   = @{ Info='Gray'; Low='DarkCyan'; Medium='Yellow'; High='Red'; Critical='Magenta' }
$script:Udp = $null

function Send-BTSyslog([string]$Severity, [string]$Payload) {
    if (-not $cfg.SyslogServer) { return }
    try {
        if (-not $script:Udp) { $script:Udp = New-Object System.Net.Sockets.UdpClient }
        $pri = 8 * 13 + $SevSyslog[$Severity]          # facility 13 = log audit
        $msg = "<$pri>1 $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')) $env:COMPUTERNAME BlueTeam - ALERT - $Payload"
        $bytes = [Text.Encoding]::UTF8.GetBytes($msg)
        if ($bytes.Length -gt 8000) { $bytes = $bytes[0..7999] }
        [void]$script:Udp.Send($bytes, $bytes.Length, $cfg.SyslogServer, $cfg.SyslogPort)
    } catch {}
}

function New-BTAlert {
    param(
        [ValidateSet('Info','Low','Medium','High','Critical')][string]$Severity,
        [string]$Rule, [string]$Title, [string]$Detail = '', [string]$Source = 'Monitor', $EventTime = $null
    )
    if (-not $EventTime) { $EventTime = Get-Date }
    $script:AlertCount++
    $a = [ordered]@{
        time = (Get-Date).ToString('o'); eventTime = ([datetime]$EventTime).ToString('o'); host = $env:COMPUTERNAME
        severity = $Severity; rule = $Rule; title = $Title; detail = ($Detail -replace '\s+', ' ').Trim(); source = $Source
    }
    $json = $a | ConvertTo-Json -Compress
    try { Add-Content -Path (Join-Path $AlertDir 'alerts.jsonl') -Value $json -Encoding UTF8 } catch {}
    $line = "{0} [{1,-8}] {2,-24} {3} | {4}" -f ([datetime]$EventTime).ToString('yyyy-MM-dd HH:mm:ss'), $Severity.ToUpper(), $Rule, $Title, $a.detail
    try { Add-Content -Path (Join-Path $AlertDir 'alerts.log') -Value $line -Encoding UTF8 } catch {}
    if ([System.Diagnostics.EventLog]::SourceExists('BlueTeamMonitor')) {
        $etype = if ($Severity -in 'High','Critical') { 'Error' } elseif ($Severity -eq 'Medium') { 'Warning' } else { 'Information' }
        $msg = "$Title`r`n`r`nRule: $Rule`r`nSeverity: $Severity`r`nSource: $Source`r`n`r`n$Detail"
        if ($msg.Length -gt 30000) { $msg = $msg.Substring(0, 30000) }
        try { Write-EventLog -LogName 'BlueTeam' -Source 'BlueTeamMonitor' -EventId $SevEventId[$Severity] -EntryType $etype -Message $msg } catch {}
    }
    Send-BTSyslog $Severity $json
    if ($script:Interactive) {
        Write-Host $line -ForegroundColor $SevColor[$Severity]
    }
}

# ------------------------------------------------------------------ event helpers
function Get-EvData($e) {
    $h = @{}
    try {
        $x = [xml]$e.ToXml()
        foreach ($d in $x.Event.EventData.Data) { if ($d.Name) { $h[$d.Name] = [string]$d.'#text' } }
    } catch {}
    return $h
}

# Command-line rules live in config\detections.json (base64 regexes, so AV/AMSI does not
# flag this script for containing attack-tool names). Add your own rules there.
$SuspiciousCmd = @()
$detFile = @((Join-Path $PSScriptRoot '..\config\detections.json'), (Join-Path $script:BTRoot 'bin\config\detections.json')) | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($detFile) {
    foreach ($r in (Get-Content $detFile -Raw | ConvertFrom-Json).rules) {
        $SuspiciousCmd += @{ P = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($r.pattern_b64)); S = [string]$r.severity; N = [string]$r.name }
    }
} else {
    Write-Warning 'config\detections.json not found - command-line detections disabled.'
}
function Test-SuspiciousCommand([string]$cmd) {
    if (-not $cmd) { return $null }
    $best = $null; $rank = @{ Low=1; Medium=2; High=3; Critical=4 }
    foreach ($r in $SuspiciousCmd) {
        if ($cmd -match $r.P) { if (-not $best -or $rank[$r.S] -gt $rank[$best.S]) { $best = $r } }
    }
    return $best
}

function Get-NewEvents([string]$Log, [int[]]$Ids, [datetime]$Since, [int]$Max = 1000) {
    $fh = @{ LogName = $Log; StartTime = $Since }
    if ($Ids) { $fh['Id'] = $Ids }
    try { @(Get-WinEvent -FilterHashtable $fh -MaxEvents $Max -ErrorAction Stop) } catch { @() }
}

function Invoke-EventRules([datetime]$Since) {
    $privGroups = '(?i)^(Administrators|Domain Admins|Enterprise Admins|Schema Admins|Backup Operators|Account Operators|Server Operators|Remote Desktop Users|Remote Management Users|DnsAdmins|Group Policy Creator Owners)$'
    $self = '(?i)BlueTeam-Monitor'

    # ---------- Security
    foreach ($e in Get-NewEvents 'Security' @(1102) $Since) { New-BTAlert Critical 'LogCleared' 'Security event log was CLEARED' "By $((Get-EvData $e).SubjectUserName)" 'Security/1102' $e.TimeCreated }
    foreach ($e in Get-NewEvents 'Security' @(4719) $Since) { $d = Get-EvData $e; New-BTAlert High 'AuditPolicyChanged' 'Audit policy changed' "By $($d.SubjectUserName): $($d.SubcategoryGuid) $($d.AuditPolicyChanges)" 'Security/4719' $e.TimeCreated }
    foreach ($e in Get-NewEvents 'Security' @(4720) $Since) { $d = Get-EvData $e; New-BTAlert High 'UserCreated' "User account created: $($d.TargetDomainName)\$($d.TargetUserName)" "By $($d.SubjectDomainName)\$($d.SubjectUserName)" 'Security/4720' $e.TimeCreated }
    foreach ($e in Get-NewEvents 'Security' @(4722,4724,4738) $Since) {
        $d = Get-EvData $e; $what = @{ 4722='enabled'; 4724='password reset'; 4738='changed' }[$e.Id]
        if ($d.SubjectUserName -match '\$$') { continue }
        New-BTAlert Medium 'UserModified' "Account $what`: $($d.TargetDomainName)\$($d.TargetUserName)" "By $($d.SubjectDomainName)\$($d.SubjectUserName)" "Security/$($e.Id)" $e.TimeCreated
    }
    foreach ($e in Get-NewEvents 'Security' @(4728,4732,4756) $Since) {
        $d = Get-EvData $e
        $sev = if ($d.TargetUserName -match $privGroups) { 'Critical' } else { 'Medium' }
        $member = if ($d.MemberName -and $d.MemberName -ne '-') { $d.MemberName } else { $d.MemberSid }
        New-BTAlert $sev 'GroupMemberAdded' "Member added to group '$($d.TargetUserName)': $member" "By $($d.SubjectDomainName)\$($d.SubjectUserName)" "Security/$($e.Id)" $e.TimeCreated
    }
    foreach ($e in Get-NewEvents 'Security' @(4698,4702) $Since) {
        $d = Get-EvData $e
        if ($d.TaskName -match $self) { continue }
        $content = if ($e.Id -eq 4698) { $d.TaskContent } else { $d.TaskContentNew }
        $cmd = ''
        try { $tx = [xml]$content; $cmd = (@($tx.Task.Actions.Exec) | ForEach-Object { "$($_.Command) $($_.Arguments)" }) -join ' ; ' } catch {}
        $verb = if ($e.Id -eq 4698) { 'created' } else { 'updated' }
        $hit = Test-SuspiciousCommand $cmd
        $sev = if ($hit -or (Test-SuspiciousTaskAction $cmd)) { 'Critical' } elseif ($e.Id -eq 4698) { 'High' } else { 'Medium' }
        New-BTAlert $sev 'ScheduledTaskEvent' "Scheduled task $verb`: $($d.TaskName)" "By $($d.SubjectDomainName)\$($d.SubjectUserName) | Action: $cmd" "Security/$($e.Id)" $e.TimeCreated
    }
    foreach ($e in Get-NewEvents 'Security' @(4699) $Since) { $d = Get-EvData $e; New-BTAlert Medium 'ScheduledTaskDeleted' "Scheduled task deleted: $($d.TaskName)" "By $($d.SubjectUserName)" 'Security/4699' $e.TimeCreated }
    foreach ($e in Get-NewEvents 'Security' @(4697) $Since) { $d = Get-EvData $e; New-BTAlert High 'ServiceInstalled' "Service installed: $($d.ServiceName)" "Path: $($d.ServiceFileName) | Account: $($d.ServiceAccount) | By $($d.SubjectUserName)" 'Security/4697' $e.TimeCreated }
    foreach ($e in Get-NewEvents 'Security' @(4946,4947,4948,4950) $Since) {
        $d = Get-EvData $e
        if ($d.RuleName -match '^BlueTeam-') { continue }
        $what = @{ 4946='added'; 4947='modified'; 4948='deleted'; 4950='setting changed' }[$e.Id]
        New-BTAlert Medium 'FirewallChange' "Firewall rule $what`: $($d.RuleName)$($d.SettingType)" "$($d.SettingValue) $($d.ModifyingApplication)" "Security/$($e.Id)" $e.TimeCreated
    }
    # Process creation with suspicious command lines
    foreach ($e in Get-NewEvents 'Security' @(4688) $Since 5000) {
        $d = Get-EvData $e
        $hit = Test-SuspiciousCommand $d.CommandLine
        if ($hit) { New-BTAlert $hit.S 'SuspiciousProcess' "$($hit.N): $($d.NewProcessName)" "User $($d.SubjectDomainName)\$($d.SubjectUserName) | Parent $($d.ParentProcessName) | $($d.CommandLine)" 'Security/4688' $e.TimeCreated }
        elseif ($d.ParentProcessName -match '(?i)\\(w3wp|sqlservr|httpd|nginx|php-cgi|tomcat\d*|java)\.exe$' -and $d.NewProcessName -match '(?i)\\(cmd|powershell|pwsh|whoami|net1?|certutil|bitsadmin|rundll32|reg)\.exe$') {
            New-BTAlert Critical 'WebShell' "Web/DB server spawned a shell: $($d.ParentProcessName) -> $($d.NewProcessName)" "$($d.CommandLine)" 'Security/4688' $e.TimeCreated
        }
    }
    # Logons: RDP + brute force
    $fails = @(Get-NewEvents 'Security' @(4625) $Since 5000)
    if ($fails.Count -gt 0) {
        $fails | ForEach-Object { $d = Get-EvData $_; [pscustomobject]@{ Ip = $d.IpAddress; User = $d.TargetUserName } } |
            Group-Object Ip | Where-Object { $_.Count -ge $FailedLogonThreshold } | ForEach-Object {
                $users = ($_.Group.User | Select-Object -Unique | Select-Object -First 10) -join ', '
                New-BTAlert High 'BruteForce' "$($_.Count) failed logons from $($_.Name)" "Accounts: $users" 'Security/4625'
            }
    }
    foreach ($e in Get-NewEvents 'Security' @(4624) $Since 5000) {
        $d = Get-EvData $e
        if ($d.LogonType -eq '10') { New-BTAlert Medium 'RdpLogon' "RDP logon: $($d.TargetDomainName)\$($d.TargetUserName) from $($d.IpAddress)" "LogonId $($d.TargetLogonId)" 'Security/4624' $e.TimeCreated }
        elseif ($d.LogonType -eq '3' -and $d.AuthenticationPackageName -eq 'NTLM' -and $d.LmPackageName -eq 'NTLM V1') {
            New-BTAlert Medium 'NtlmV1Logon' "NTLMv1 network logon: $($d.TargetUserName) from $($d.IpAddress)" $d.WorkstationName 'Security/4624' $e.TimeCreated
        }
        elseif ($d.LogonType -eq '9') { New-BTAlert High 'NewCredentialsLogon' "LogonType 9 (runas /netonly / pass-the-hash): $($d.SubjectUserName)" "Process $($d.ProcessName)" 'Security/4624' $e.TimeCreated }
    }

    # ---------- System
    foreach ($e in Get-NewEvents 'System' @(104) $Since) { New-BTAlert Critical 'LogCleared' 'An event log was CLEARED' ($e.Message -replace '\s+', ' ') 'System/104' $e.TimeCreated }
    foreach ($e in Get-NewEvents 'System' @(7045) $Since) {
        $d = Get-EvData $e
        $sev = if ((Test-SuspiciousCommand $d.ImagePath) -or $d.ImagePath -match '(?i)(\\users\\|\\temp\\|\\programdata\\|%comspec%|cmd(\.exe)? /c|powershell)') { 'Critical' } else { 'High' }
        New-BTAlert $sev 'ServiceInstalled' "New service: $($d.ServiceName)" "Image: $($d.ImagePath) | Start: $($d.StartType) | Account: $($d.AccountName)" 'System/7045' $e.TimeCreated
    }
    foreach ($e in Get-NewEvents 'System' @(7040) $Since) {
        $d = Get-EvData $e
        if ($d.param1 -match '(?i)Background Intelligent Transfer|Windows Modules Installer|Windows Update|Microsoft Edge|Delivery Optimization') { continue }
        New-BTAlert Low 'ServiceStartTypeChanged' "Service start type changed: $($d.param1) $($d.param2) -> $($d.param3)" '' 'System/7040' $e.TimeCreated
    }
    foreach ($e in Get-NewEvents 'System' @(7034) $Since) { $d = Get-EvData $e; New-BTAlert Medium 'ServiceCrashed' "Service terminated unexpectedly: $($d.param1)" 'Check scored services!' 'System/7034' $e.TimeCreated }

    # ---------- Task Scheduler operational
    foreach ($e in Get-NewEvents 'Microsoft-Windows-TaskScheduler/Operational' @(106,140,141) $Since) {
        $d = Get-EvData $e
        if ($d.TaskName -match $self) { continue }
        $what = @{ 106='registered'; 140='updated'; 141='deleted' }[$e.Id]
        $sev = if ($e.Id -eq 106) { 'High' } else { 'Medium' }
        New-BTAlert $sev 'ScheduledTaskEvent' "Task $what`: $($d.TaskName)" "User: $($d.UserName) $($d.UserContext)" "TaskScheduler/$($e.Id)" $e.TimeCreated
    }

    # ---------- PowerShell
    foreach ($e in Get-NewEvents 'Microsoft-Windows-PowerShell/Operational' @(4104) $Since 2000) {
        $d = Get-EvData $e
        if ($d.Path -match '(?i)\\BlueTeam') { continue }
        $hit = Test-SuspiciousCommand $d.ScriptBlockText
        if ($hit) { New-BTAlert $hit.S 'SuspiciousScriptBlock' "$($hit.N) in PowerShell script block" ($d.ScriptBlockText.Substring(0, [Math]::Min(1500, $d.ScriptBlockText.Length))) 'PowerShell/4104' $e.TimeCreated }
        elseif ($e.LevelDisplayName -eq 'Warning' -or $e.Level -eq 3) {
            New-BTAlert Medium 'SuspiciousScriptBlock' 'PowerShell flagged a script block as suspicious' ($d.ScriptBlockText.Substring(0, [Math]::Min(1500, $d.ScriptBlockText.Length))) 'PowerShell/4104' $e.TimeCreated
        }
    }

    # ---------- Defender
    $def = 'Microsoft-Windows-Windows Defender/Operational'
    foreach ($e in Get-NewEvents $def @(1006,1116,1117) $Since) { New-BTAlert Critical 'MalwareDetected' 'Defender detected malware' ($e.Message -replace '\s+', ' ') "Defender/$($e.Id)" $e.TimeCreated }
    foreach ($e in Get-NewEvents $def @(5001,5010,5012) $Since) { New-BTAlert Critical 'DefenderDisabled' 'Defender protection was DISABLED' ($e.Message -replace '\s+', ' ') "Defender/$($e.Id)" $e.TimeCreated }
    foreach ($e in Get-NewEvents $def @(5007) $Since) {
        if ($e.Message -match '(?i)Exclusions|DisableRealtime|DisableAntiSpyware|TamperProtection') { New-BTAlert High 'DefenderConfigChanged' 'Defender configuration changed (exclusions / protection)' ($e.Message -replace '\s+', ' ') 'Defender/5007' $e.TimeCreated }
    }
    foreach ($e in Get-NewEvents $def @(1121,1122) $Since) { New-BTAlert Medium 'AsrHit' 'Attack Surface Reduction rule fired (audit/block)' ($e.Message -replace '\s+', ' ') "Defender/$($e.Id)" $e.TimeCreated }

    # ---------- WMI persistence
    foreach ($e in Get-NewEvents 'Microsoft-Windows-WMI-Activity/Operational' @(5861) $Since) { New-BTAlert Critical 'WmiPersistence' 'Permanent WMI event subscription registered' ($e.Message -replace '\s+', ' ') 'WMI/5861' $e.TimeCreated }

    # ---------- Sysmon (if installed)
    $sm = 'Microsoft-Windows-Sysmon/Operational'
    if (Get-WinEvent -ListLog $sm -ErrorAction SilentlyContinue) {
        foreach ($e in Get-NewEvents $sm @(8) $Since) { $d = Get-EvData $e; New-BTAlert High 'RemoteThread' "CreateRemoteThread: $($d.SourceImage) -> $($d.TargetImage)" '' 'Sysmon/8' $e.TimeCreated }
        foreach ($e in Get-NewEvents $sm @(10) $Since) { $d = Get-EvData $e; New-BTAlert Critical 'LsassAccess' "LSASS accessed by $($d.SourceImage)" "GrantedAccess $($d.GrantedAccess)" 'Sysmon/10' $e.TimeCreated }
        foreach ($e in Get-NewEvents $sm @(19,20,21) $Since) { $d = Get-EvData $e; New-BTAlert Critical 'WmiPersistence' "Sysmon WMI event ($($e.Id)) $($d.Name) $($d.Destination)" "$($d.Query) $($d.Consumer)" "Sysmon/$($e.Id)" $e.TimeCreated }
        foreach ($e in Get-NewEvents $sm @(25) $Since) { $d = Get-EvData $e; New-BTAlert High 'ProcessTampering' "Process tampering: $($d.Image)" $d.Type 'Sysmon/25' $e.TimeCreated }
        foreach ($e in Get-NewEvents $sm @(3) $Since) {
            $d = Get-EvData $e
            if ($d.DestinationPort -in '4444','1337','31337' -or $d.Image -match '(?i)\\(nc|nc64|ncat|socat)\.exe$') {
                New-BTAlert Critical 'C2Connection' "Suspicious connection: $($d.Image) -> $($d.DestinationIp):$($d.DestinationPort)" '' 'Sysmon/3' $e.TimeCreated
            }
        }
        foreach ($e in Get-NewEvents $sm @(11) $Since) {
            $d = Get-EvData $e
            if ($d.TargetFilename -match '(?i)\\inetpub\\.*\.(aspx?|php|jsp|ashx)$') { New-BTAlert Critical 'WebShell' "Script file dropped in web root: $($d.TargetFilename)" "By $($d.Image)" 'Sysmon/11' $e.TimeCreated }
            elseif ($d.TargetFilename -match '(?i)\\Start Menu\\Programs\\Startup\\') { New-BTAlert High 'StartupFolder' "File dropped in Startup folder: $($d.TargetFilename)" "By $($d.Image)" 'Sysmon/11' $e.TimeCreated }
            elseif ($d.TargetFilename -match '(?i)\.(dmp|kirbi)$') { New-BTAlert High 'CredDumpFile' "Possible credential dump file: $($d.TargetFilename)" "By $($d.Image)" 'Sysmon/11' $e.TimeCreated }
        }
    }
}

# ------------------------------------------------------------------ scheduled-task heuristics
function Test-SuspiciousTaskAction([string]$cmd, [switch]$StrongOnly) {
    if (-not $cmd) { return $false }
    $writable = '(?i)(\\Users\\|\\AppData\\|\\Temp\\|\\Tmp\\|C:\\ProgramData\\(?!Microsoft)|\\PerfLogs\\|\\Public\\|\\Windows\\Tasks\\|\\Recycle|\\Fonts\\)'
    # executable = first (optionally quoted) token
    $exe = if ($cmd -match '^\s*"([^"]+)"') { $Matches[1] } else { ($cmd.Trim() -split '\s+')[0] }
    $isInterp = $exe -match '(?i)(^|\\)(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|python\d*|java|javaw|node)(\.exe)?$'
    # strong indicators: binary in a user-writable location (or an interpreter pointed at one),
    # URLs / UNC to IPs, encoded or in-memory PowerShell
    $strong = ($exe -match $writable -or ($isInterp -and $cmd -match $writable) -or
               $cmd -match '(?i)(http://|https://|\\\\[0-9]{1,3}\.)' -or
               $cmd -match '(?i)\s-e(c|nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}|frombase64string|\biex\b|invoke-expression|downloadstring')
    if ($strong -or $StrongOnly) { return $strong }
    # living-off-the-land binaries commonly used for persistence
    return ($cmd -match '(?i)\b(mshta|regsvr32|rundll32|certutil|bitsadmin|wscript|cscript|msbuild|installutil|regasm|regsvcs|cmstp|forfiles|nc|nc64|ncat|socat)(\.exe)?\b')
}

function Get-TaskRisk($t) {
    $reasons = @()
    $cmd = "$($t.Command)"
    $isMs = $t.TaskPath -match '^\\Microsoft\\'
    $trustedBin = $cmd -match '(?i)^"?(%windir%|%systemroot%|C:\\Windows\\|C:\\Program Files|%ProgramFiles%|%ProgramFiles\(x86\)%|%ProgramW6432%|%CommonProgramFiles%|%CommonProgramFiles\(x86\)%|C:\\ProgramData\\Microsoft\\)'
    if ($isMs) {
        if (Test-SuspiciousTaskAction $cmd -StrongOnly) { $reasons += 'suspicious action' }
        if ($cmd -and -not $trustedBin -and $cmd -notmatch '^(?i)"?[a-z0-9_.-]+\.exe\b') { $reasons += 'non-Windows binary hiding in \Microsoft\ folder' }
    } else {
        if (Test-SuspiciousTaskAction $cmd) { $reasons += 'suspicious action' }
        if ($t.Principal -match '(?i)^(SYSTEM|S-1-5-18|NT AUTHORITY\\SYSTEM|LocalSystem)$' -and -not $trustedBin) { $reasons += 'runs as SYSTEM from a non-standard path' }
        if ($t.Hidden) { $reasons += 'hidden' }
        if ($t.MinRepeatMinutes -and [int]$t.MinRepeatMinutes -le 5) { $reasons += "repeats every $($t.MinRepeatMinutes) min" }
    }
    return $reasons
}

function Convert-IsoDuration([string]$d) {
    if (-not $d) { return $null }
    try { return [int][System.Xml.XmlConvert]::ToTimeSpan($d).TotalMinutes } catch { return $null }
}

# ------------------------------------------------------------------ state snapshot
function Get-BTSnapshot {
    $snap = [ordered]@{}

    # Scheduled tasks
    $tasks = @{}
    foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        $key = "$($t.TaskPath)$($t.TaskName)"
        if ($key -match '(?i)BlueTeam-Monitor') { continue }
        $exec = @($t.Actions | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_TaskExecAction' } | ForEach-Object { ("$($_.Execute) $($_.Arguments)").Trim() })
        $com  = @($t.Actions | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_TaskComHandlerAction' } | ForEach-Object { $_.ClassId })
        $rep  = @($t.Triggers | ForEach-Object { if ($_.Repetition) { Convert-IsoDuration $_.Repetition.Interval } } | Where-Object { $_ }) | Sort-Object | Select-Object -First 1
        $tasks[$key] = [ordered]@{
            TaskPath = $t.TaskPath; Command = ($exec -join ' ; '); ComHandler = ($com -join ','); Principal = "$($t.Principal.UserId)"
            Author = "$($t.Author)"; Hidden = [bool]$t.Settings.Hidden; State = "$($t.State)"; MinRepeatMinutes = $rep
            Triggers = (@($t.Triggers | ForEach-Object { $_.CimClass.CimClassName -replace 'MSFT_Task','' }) -join ',')
        }
    }
    $snap.Tasks = $tasks

    # Tasks in the registry without a Security Descriptor = hidden from schtasks/Get-ScheduledTask
    $hidden = @()
    try {
        Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree' -Recurse -ErrorAction Stop | ForEach-Object {
            $names = $_.GetValueNames()
            if ($names -contains 'Id' -and $names -notcontains 'SD') { $hidden += ($_.Name -replace '^.*\\TaskCache\\Tree', '') }
        }
    } catch {}
    $snap.HiddenTasks = $hidden

    # Services
    $svcs = @{}
    foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) {
        $svcs[$s.Name] = [ordered]@{ Path = "$($s.PathName)"; StartMode = "$($s.StartMode)"; Account = "$($s.StartName)"; State = "$($s.State)" }
    }
    $snap.Services = $svcs

    # Listening ports
    $ports = @{}
    foreach ($l in @(Get-BTListeningPorts)) { $ports["$($l.Protocol)/$($l.Port)"] = "$($l.Process)" }
    $snap.Ports = $ports

    # Local Administrators (works on DCs too: BUILTIN\Administrators)
    $admins = @()
    try {
        $grp = [ADSI]"WinNT://./Administrators,group"
        $admins = @($grp.psbase.Invoke('Members') | ForEach-Object { $_.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $_, $null) -replace '^WinNT://', '' })
    } catch {}
    $snap.Admins = @($admins | Sort-Object)

    # Autoruns
    $runs = @{}
    $runKeys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
               'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
               'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run','HKU:\.DEFAULT\Software\Microsoft\Windows\CurrentVersion\Run'
    if (-not (Get-PSDrive HKU -ErrorAction SilentlyContinue)) { New-PSDrive -Name HKU -PSProvider Registry -Root HKEY_USERS -ErrorAction SilentlyContinue | Out-Null }
    Get-ChildItem 'HKU:\' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object {
        $runKeys += "HKU:\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\Run"
        $runKeys += "HKU:\$($_.PSChildName)\Software\Microsoft\Windows\CurrentVersion\RunOnce"
    }
    foreach ($k in $runKeys) {
        if (-not (Test-Path $k)) { continue }
        $item = Get-Item $k
        foreach ($n in $item.GetValueNames()) { $runs["$k\$n"] = "$($item.GetValue($n))" }
    }
    $wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
    if ($wl) { $runs['Winlogon\Userinit'] = "$($wl.Userinit)"; $runs['Winlogon\Shell'] = "$($wl.Shell)" }
    $aid = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' -ErrorAction SilentlyContinue
    if ($aid -and "$($aid.AppInit_DLLs)".Trim()) { $runs['AppInit_DLLs'] = "$($aid.AppInit_DLLs)" }
    Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' -ErrorAction SilentlyContinue | ForEach-Object {
        $dbg = $_.GetValue('Debugger'); if ($dbg) { $runs["IFEO\$($_.PSChildName)"] = "$dbg" }
    }
    Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit' -ErrorAction SilentlyContinue | ForEach-Object {
        $mp = $_.GetValue('MonitorProcess'); if ($mp) { $runs["SilentProcessExit\$($_.PSChildName)"] = "$mp" }
    }
    $lsaPkgs = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue)
    if ($lsaPkgs) { $runs['Lsa\Security Packages'] = (@($lsaPkgs.'Security Packages') -join ','); $runs['Lsa\Notification Packages'] = (@($lsaPkgs.'Notification Packages') -join ',') }
    $startup = @("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp")
    Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object { $startup += "$($_.FullName)\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup" }
    foreach ($s in $startup) { Get-ChildItem $s -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object { $runs["Startup\$($_.FullName)"] = "$($_.Length)" } }
    $snap.Autoruns = $runs

    # WMI permanent subscriptions
    $wmi = @{}
    foreach ($cls in '__EventFilter','CommandLineEventConsumer','ActiveScriptEventConsumer','__FilterToConsumerBinding') {
        Get-CimInstance -Namespace root\subscription -ClassName $cls -ErrorAction SilentlyContinue | ForEach-Object {
            $id = if ($cls -eq '__FilterToConsumerBinding') { "$($_.Filter) -> $($_.Consumer)" } else { $_.Name }
            $val = switch ($cls) { 'CommandLineEventConsumer' { "$($_.CommandLineTemplate) $($_.ExecutablePath)" } 'ActiveScriptEventConsumer' { "$($_.ScriptingEngine): $($_.ScriptText)" } '__EventFilter' { "$($_.Query)" } default { '' } }
            $wmi["$cls`:$id"] = "$val"
        }
    }
    $snap.Wmi = $wmi

    # Defender
    $defender = [ordered]@{}
    try {
        $mp = Get-MpPreference -ErrorAction Stop; $st = Get-MpComputerStatus -ErrorAction SilentlyContinue
        $defender.Exclusions = @(@($mp.ExclusionPath) + @($mp.ExclusionProcess) + @($mp.ExclusionExtension) | Where-Object { $_ -and $_ -notmatch '^N/A' } | Sort-Object)
        $defender.RealTime = if ($st) { [bool]$st.RealTimeProtectionEnabled } else { -not [bool]$mp.DisableRealtimeMonitoring }
        $defender.Tamper = if ($st) { [bool]$st.IsTamperProtected } else { $null }
    } catch {}
    $snap.Defender = $defender

    # Firewall profiles
    $fw = @{}
    Get-NetFirewallProfile -ErrorAction SilentlyContinue | ForEach-Object { $fw[$_.Name] = "$($_.Enabled)/$($_.DefaultInboundAction)" }
    $snap.Firewall = $fw

    # SMB shares
    $shares = @{}
    Get-SmbShare -ErrorAction SilentlyContinue | ForEach-Object { $shares[$_.Name] = "$($_.Path)" }
    $snap.Shares = $shares

    # Accessibility binaries
    $acc = @{}
    foreach ($exe in 'sethc.exe','utilman.exe','osk.exe','Magnify.exe','Narrator.exe','DisplaySwitch.exe','AtBroker.exe') {
        $p = Join-Path "$env:windir\System32" $exe
        if (Test-Path $p) { $acc[$exe] = (Get-FileHash $p -Algorithm SHA256).Hash }
    }
    $snap.Accessibility = $acc
    $shells = @()
    foreach ($s in "$env:windir\System32\cmd.exe","$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe","$env:windir\explorer.exe") { if (Test-Path $s) { $shells += (Get-FileHash $s -Algorithm SHA256).Hash } }
    $snap.ShellHashes = $shells

    return $snap
}

function ConvertTo-Hashtable($o) {
    # Snapshots are hashtables when fresh and PSCustomObjects when read back from JSON
    $h = @{}
    if ($null -eq $o) { return $h }
    if ($o -is [System.Collections.IDictionary]) { foreach ($k in $o.Keys) { $h[$k] = $o[$k] }; return $h }
    foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = $p.Value }
    return $h
}

function Compare-Map($old, $new, [string]$Area, [scriptblock]$OnAdd, [scriptblock]$OnChange, [scriptblock]$OnRemove) {
    $o = ConvertTo-Hashtable $old; $n = ConvertTo-Hashtable $new
    foreach ($k in $n.Keys) {
        if (-not $o.ContainsKey($k)) { if ($OnAdd) { & $OnAdd $k $n[$k] } }
        elseif (($o[$k] | ConvertTo-Json -Compress -Depth 4) -ne ($n[$k] | ConvertTo-Json -Compress -Depth 4)) { if ($OnChange) { & $OnChange $k $o[$k] $n[$k] } }
    }
    foreach ($k in $o.Keys) { if (-not $n.ContainsKey($k)) { if ($OnRemove) { & $OnRemove $k $o[$k] } } }
}

function Invoke-StateRules($prev, $cur) {
    # Scheduled tasks
    Compare-Map $prev.Tasks $cur.Tasks 'Tasks' -OnAdd {
        param($k, $v)
        $r = @(Get-TaskRisk ([pscustomobject]$v))
        $sev = if ($r.Count -gt 0) { 'Critical' } else { 'High' }
        New-BTAlert $sev 'NewScheduledTask' "New scheduled task: $k" "Run as $($v.Principal) | $($v.Command)$($v.ComHandler) | Triggers $($v.Triggers)$(if($r){' | RISK: ' + ($r -join '; ')})" 'StateDiff'
    } -OnChange {
        param($k, $o, $v)
        $r = @(Get-TaskRisk ([pscustomobject]$v))
        if ("$($o.Command)" -ne "$($v.Command)" -or "$($o.Principal)" -ne "$($v.Principal)") {
            $sev = if ($r.Count -gt 0) { 'Critical' } else { 'High' }
            New-BTAlert $sev 'ScheduledTaskModified' "Scheduled task action/principal CHANGED: $k" "Was: [$($o.Principal)] $($o.Command) | Now: [$($v.Principal)] $($v.Command)$(if($r){' | RISK: ' + ($r -join '; ')})" 'StateDiff'
        } elseif ("$($o.State)" -ne "$($v.State)" -and $v.State -eq 'Disabled' -and $k -notmatch '^\\Microsoft\\') {
            New-BTAlert Low 'ScheduledTaskDisabled' "Scheduled task disabled: $k" '' 'StateDiff'
        } elseif ("$($o.Triggers)" -ne "$($v.Triggers)" -or "$($o.MinRepeatMinutes)" -ne "$($v.MinRepeatMinutes)" -or [bool]$o.Hidden -ne [bool]$v.Hidden) {
            New-BTAlert Medium 'ScheduledTaskModified' "Scheduled task triggers/settings changed: $k" "Triggers $($o.Triggers) -> $($v.Triggers) | repeat $($o.MinRepeatMinutes) -> $($v.MinRepeatMinutes) min | hidden $($o.Hidden) -> $($v.Hidden)" 'StateDiff'
        }
    } -OnRemove { param($k, $o) if ($k -notmatch '^\\Microsoft\\') { New-BTAlert Low 'ScheduledTaskRemoved' "Scheduled task removed: $k" "$($o.Command)" 'StateDiff' } }

    foreach ($h in @($cur.HiddenTasks)) { if (@($prev.HiddenTasks) -notcontains $h) { New-BTAlert Critical 'HiddenScheduledTask' "HIDDEN scheduled task (SD value removed): $h" 'Invisible to schtasks/Task Scheduler. Inspect HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree' 'StateDiff' } }

    # Services
    Compare-Map $prev.Services $cur.Services 'Services' -OnAdd {
        param($k, $v)
        $sev = if ($v.Path -match '(?i)(\\users\\|\\temp\\|\\programdata\\|cmd(\.exe)? /c|powershell|rundll32|mshta)') { 'Critical' } else { 'High' }
        New-BTAlert $sev 'NewService' "New service: $k" "$($v.Path) | $($v.StartMode) | $($v.Account)" 'StateDiff'
    } -OnChange {
        param($k, $o, $v)
        if ("$($o.Path)" -ne "$($v.Path)") { New-BTAlert Critical 'ServiceBinaryChanged' "Service binary path CHANGED: $k" "Was: $($o.Path) | Now: $($v.Path)" 'StateDiff' }
        elseif ("$($o.Account)" -ne "$($v.Account)") { New-BTAlert High 'ServiceAccountChanged' "Service account changed: $k" "$($o.Account) -> $($v.Account)" 'StateDiff' }
        elseif ("$($o.State)" -eq 'Running' -and "$($v.State)" -eq 'Stopped' -and "$($v.StartMode)" -eq 'Auto') { New-BTAlert Medium 'AutoServiceStopped' "Automatic service STOPPED: $k" 'If this is a scored service, restart it: Start-Service' 'StateDiff' }
        elseif ("$($o.StartMode)" -ne "$($v.StartMode)") { New-BTAlert Low 'ServiceStartModeChanged' "Service start mode: $k $($o.StartMode) -> $($v.StartMode)" '' 'StateDiff' }
    } -OnRemove { param($k, $o) New-BTAlert Medium 'ServiceRemoved' "Service removed: $k" "$($o.Path)" 'StateDiff' }

    # Ports
    Compare-Map $prev.Ports $cur.Ports 'Ports' -OnAdd {
        param($k, $v)
        $sev = if ($v -match '^(?i)(nc|nc64|ncat|socat|powershell|pwsh|cmd|python\d*|perl|ruby|rundll32|regsvr32|mshta|wscript|cscript)$' -or $k -match '/(4444|1337|31337|5555|6666|9001)$') { 'Critical' } else { 'Medium' }
        New-BTAlert $sev 'NewListener' "New listening port $k ($v)" '' 'StateDiff'
    } -OnRemove { param($k, $o) New-BTAlert Medium 'ListenerGone' "Port $k ($o) is NO LONGER listening" 'If this is a scored service it may be DOWN.' 'StateDiff' }

    # Administrators
    foreach ($a in @($cur.Admins)) { if (@($prev.Admins) -notcontains $a) { New-BTAlert Critical 'NewAdmin' "New member of local Administrators: $a" '' 'StateDiff' } }
    foreach ($a in @($prev.Admins)) { if (@($cur.Admins) -notcontains $a) { New-BTAlert Medium 'AdminRemoved' "Removed from local Administrators: $a" '' 'StateDiff' } }

    # Autoruns
    Compare-Map $prev.Autoruns $cur.Autoruns 'Autoruns' -OnAdd {
        param($k, $v)
        $sev = if ($k -match '^(IFEO|SilentProcessExit|Lsa|AppInit)') { 'Critical' } else { 'High' }
        New-BTAlert $sev 'NewAutorun' "New autorun / persistence entry: $k" "$v" 'StateDiff'
    } -OnChange { param($k, $o, $v) New-BTAlert High 'AutorunChanged' "Autorun changed: $k" "Was: $o | Now: $v" 'StateDiff' }

    # WMI
    Compare-Map $prev.Wmi $cur.Wmi 'Wmi' -OnAdd { param($k, $v) New-BTAlert Critical 'WmiSubscription' "New WMI subscription object: $k" "$v" 'StateDiff' } `
        -OnChange { param($k, $o, $v) New-BTAlert Critical 'WmiSubscription' "WMI subscription changed: $k" "$v" 'StateDiff' }

    # Defender
    if ($cur.Defender -and $prev.Defender) {
        foreach ($x in @($cur.Defender.Exclusions)) { if (@($prev.Defender.Exclusions) -notcontains $x) { New-BTAlert Critical 'DefenderExclusion' "New Defender exclusion: $x" '' 'StateDiff' } }
        if ($prev.Defender.RealTime -and -not $cur.Defender.RealTime) { New-BTAlert Critical 'DefenderDisabled' 'Defender real-time protection turned OFF' 'Set-MpPreference -DisableRealtimeMonitoring $false' 'StateDiff' }
    }

    # Firewall
    Compare-Map $prev.Firewall $cur.Firewall 'Firewall' -OnChange {
        param($k, $o, $v)
        $sev = if ($v -match '^False') { 'Critical' } else { 'High' }
        New-BTAlert $sev 'FirewallProfileChanged' "Firewall profile $k changed: $o -> $v" '(Enabled/DefaultInbound)' 'StateDiff'
    }

    # Shares
    Compare-Map $prev.Shares $cur.Shares 'Shares' -OnAdd { param($k, $v) New-BTAlert Medium 'NewShare' "New SMB share: $k -> $v" '' 'StateDiff' } `
        -OnChange { param($k, $o, $v) New-BTAlert Medium 'ShareChanged' "SMB share path changed: $k $o -> $v" '' 'StateDiff' }

    # Accessibility binaries
    $ca = ConvertTo-Hashtable $cur.Accessibility; $pa = ConvertTo-Hashtable $prev.Accessibility
    foreach ($k in $ca.Keys) {
        if (@($cur.ShellHashes) -contains $ca[$k]) { if (-not ($pa.ContainsKey($k) -and @($prev.ShellHashes) -contains $pa[$k])) { New-BTAlert Critical 'AccessibilityBackdoor' "$k has been replaced with a shell (sticky-keys backdoor)" '' 'StateDiff' } }
        elseif ($pa.ContainsKey($k) -and $pa[$k] -ne $ca[$k]) { New-BTAlert High 'AccessibilityChanged' "$k binary hash changed" '' 'StateDiff' }
    }
}

function Invoke-Hunt($snap) {
    Write-BT 'Threat hunt: existing persistence' -Level Head
    $n = 0
    foreach ($k in $snap.Tasks.Keys) {
        $t = [pscustomobject]$snap.Tasks[$k]
        $r = @(Get-TaskRisk $t)
        if ($r.Count -gt 0) { $n++; New-BTAlert High 'HuntScheduledTask' "Suspicious scheduled task: $k" "Run as $($t.Principal) | $($t.Command) | RISK: $($r -join '; ')" 'Hunt' }
    }
    foreach ($h in $snap.HiddenTasks) { $n++; New-BTAlert Critical 'HuntHiddenTask' "Hidden scheduled task: $h" '' 'Hunt' }
    foreach ($k in $snap.Services.Keys) {
        $s = $snap.Services[$k]
        if ($s.Path -match '(?i)(\\users\\|\\temp\\|\\appdata\\|\\perflogs\\|cmd(\.exe)? /c|powershell.*-e|rundll32|mshta|\\public\\)') { $n++; New-BTAlert High 'HuntService' "Suspicious service: $k" "$($s.Path) | $($s.Account)" 'Hunt' }
    }
    foreach ($k in $snap.Autoruns.Keys) {
        $v = $snap.Autoruns[$k]
        if ($k -match '^(IFEO|SilentProcessExit|AppInit)') { $n++; New-BTAlert High 'HuntAutorun' "Hijack entry: $k" $v 'Hunt' }
        elseif ($k -match '^Winlogon\\Userinit' -and $v -notmatch '^(?i)C:\\Windows\\system32\\userinit\.exe,?$') { $n++; New-BTAlert High 'HuntAutorun' 'Non-default Winlogon Userinit' $v 'Hunt' }
        elseif ($k -match '^Winlogon\\Shell' -and $v -notmatch '^(?i)explorer\.exe$') { $n++; New-BTAlert High 'HuntAutorun' 'Non-default Winlogon Shell' $v 'Hunt' }
        elseif ($k -notmatch '^(Winlogon|Lsa)' -and (Test-SuspiciousTaskAction $v)) { $n++; New-BTAlert High 'HuntAutorun' "Suspicious autorun: $k" $v 'Hunt' }
    }
    foreach ($k in $snap.Wmi.Keys) {
        if ($k -match '(?i)SCM Event Log|BVTFilter|NTEventLogEventConsumer') { continue }
        if ($k -match '^(CommandLineEventConsumer|ActiveScriptEventConsumer|__FilterToConsumerBinding)') { $n++; New-BTAlert Critical 'HuntWmi' "WMI persistence object: $k" $snap.Wmi[$k] 'Hunt' }
    }
    foreach ($k in $snap.Accessibility.Keys) { if (@($snap.ShellHashes) -contains $snap.Accessibility[$k]) { $n++; New-BTAlert Critical 'HuntAccessibility' "$k is a copy of a shell binary" '' 'Hunt' } }
    foreach ($x in @($snap.Defender.Exclusions)) { $n++; New-BTAlert Medium 'HuntDefenderExclusion' "Defender exclusion present: $x" '' 'Hunt' }
    foreach ($k in $snap.Ports.Keys) { if ($snap.Ports[$k] -match '^(?i)(nc|nc64|ncat|socat|powershell|pwsh|cmd|python\d*|perl|ruby|rundll32|regsvr32|mshta|wscript|cscript)$') { $n++; New-BTAlert Critical 'HuntListener' "Shell-like process listening: $k ($($snap.Ports[$k]))" '' 'Hunt' } }
    foreach ($a in $snap.Admins) { Write-BT "  admin: $a" -Level Skip }
    Write-BT "$n hunt finding(s)." -Level Info
}

# ------------------------------------------------------------------ one monitoring pass
function Invoke-MonitorPass([switch]$NoEvents) {
    $stateFile = Join-Path $StateDir 'snapshot.json'
    $lastFile  = Join-Path $StateDir 'lastrun.txt'
    $now = Get-Date
    $since = $now.AddMinutes(-$InitialLookbackMinutes)
    if (Test-Path $lastFile) { try { $since = [datetime]::Parse((Get-Content $lastFile -Raw).Trim()).AddSeconds(-5) } catch {} }

    $cur = Get-BTSnapshot
    $first = -not (Test-Path $stateFile)
    if ($first) {
        Write-BT 'No baseline yet - creating one and running a hunt of existing persistence.' -Level Warn
        Invoke-Hunt $cur
    } else {
        $prev = Get-Content $stateFile -Raw | ConvertFrom-Json
        Invoke-StateRules $prev ([pscustomobject]$cur)
    }
    ($cur | ConvertTo-Json -Depth 6) | Set-Content -Path $stateFile -Encoding UTF8
    if ($first) { Copy-Item $stateFile (Join-Path $StateDir 'baseline-original.json') -Force }

    if (-not $NoEvents) { Invoke-EventRules $since }
    $now.ToString('o') | Set-Content -Path $lastFile -Encoding UTF8

    # heartbeat so the collector notices if this monitor is killed
    Send-BTSyslog 'Info' (([ordered]@{ time=(Get-Date).ToString('o'); host=$env:COMPUTERNAME; severity='Info'; rule='Heartbeat'; title='monitor alive'; detail="alerts this pass: $($script:AlertCount)"; source='Monitor' }) | ConvertTo-Json -Compress)
}

# ------------------------------------------------------------------ entry points
if ($Install) {
    if (-not [System.Diagnostics.EventLog]::SourceExists('BlueTeamMonitor')) {
        New-EventLog -LogName 'BlueTeam' -Source 'BlueTeamMonitor'
        Limit-EventLog -LogName 'BlueTeam' -MaximumSize 64MB -OverflowAction OverwriteAsNeeded
    }
    $cfg | ConvertTo-Json | Set-Content -Path $ConfigFile -Encoding UTF8
    # Copy the toolkit to C:\BlueTeam\bin so the task does not depend on a USB stick / download folder
    $bin = Join-Path $script:BTRoot 'bin'
    New-Item -ItemType Directory -Path "$bin\scripts", "$bin\lib", "$bin\config" -Force | Out-Null
    Copy-Item (Join-Path $PSScriptRoot '..\config\detections.json') "$bin\config\" -Force
    Copy-Item (Join-Path $PSScriptRoot '..\lib\BlueTeam.Common.ps1') "$bin\lib\" -Force
    Copy-Item $PSCommandPath "$bin\scripts\" -Force
    $script = "$bin\scripts\BlueTeam-Monitor.ps1"
    $action  = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$script`" -Once"
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes $IntervalMinutes)
    $boot    = New-ScheduledTaskTrigger -AtStartup
    $princ   = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $set     = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $TaskName -TaskPath '\' -Action $action -Trigger @($trigger, $boot) -Principal $princ -Settings $set -Description 'BlueTeam toolkit: detection pass (reports only, never blocks).' -Force | Out-Null
    Write-BT "Installed scheduled task '$TaskName' (every $IntervalMinutes min, as SYSTEM) -> $script" -Level Ok
    if ($cfg.SyslogServer) { Write-BT "Alerts + heartbeats will be sent to syslog $($cfg.SyslogServer):$($cfg.SyslogPort)" -Level Ok }
    Write-BT 'Running first pass now (baseline + hunt)...' -Level Info
    $script:Interactive = $true
    Invoke-MonitorPass
    Write-BT "Alerts: $AlertDir\alerts.log  |  Event Viewer > Applications and Services Logs > BlueTeam" -Level Info
    return
}

if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Write-BT "Removed scheduled task '$TaskName'. Alerts and state in $($script:BTRoot) are kept." -Level Ok
    return
}

if ($Hunt) {
    $script:Interactive = $true
    Invoke-Hunt (Get-BTSnapshot)
    return
}

if ($Watch) {
    $script:Interactive = $true
    Write-BT "Watching $env:COMPUTERNAME every $WatchSeconds s. Ctrl+C to stop." -Level Head
    if (-not (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue)) { Write-BT 'Tip: -Install keeps monitoring running after you close this window.' -Level Skip }
    while ($true) {
        $script:AlertCount = 0
        Invoke-MonitorPass
        if ($script:AlertCount -eq 0) { Write-Host ("{0} no new alerts" -f (Get-Date -Format 'HH:mm:ss')) -ForegroundColor DarkGray }
        Start-Sleep -Seconds $WatchSeconds
    }
}

# default: one pass (used by the scheduled task)
$script:Interactive = [Environment]::UserInteractive -and -not ([Environment]::GetCommandLineArgs() -contains '-NonInteractive')
Invoke-MonitorPass
