<#
.SYNOPSIS
    End-to-end test of the toolkit on a THROWAWAY Windows Server (GitHub Actions runner).

.DESCRIPTION
    DESTRUCTIVE: weakens the box on purpose (firewall off, WDigest on, sticky-keys IFEO),
    runs audit / apply / logging / monitor, simulates red-team activity (malicious
    scheduled task, new admin, backdoor service, Run key, log clearing, firewall off),
    checks the alerts fire, then restores and checks the restore.

    NEVER run this on a real server.
#>
$ErrorActionPreference = 'Continue'
if ($env:GITHUB_ACTIONS -ne 'true' -and $env:BLUETEAM_ALLOW_DESTRUCTIVE_TESTS -ne '1') {
    throw 'Refusing to run outside GitHub Actions (set BLUETEAM_ALLOW_DESTRUCTIVE_TESTS=1 on a disposable VM to override).'
}
$repo = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$env:BLUETEAM_ROOT = 'C:\BlueTeam'
$S = Join-Path $repo 'scripts'
$script:Pass = 0; $script:Fails = New-Object System.Collections.ArrayList

function Check([string]$Name, [bool]$Cond, [string]$Detail = '') {
    if ($Cond) { $script:Pass++; Write-Host "PASS  $Name" -ForegroundColor Green }
    else {
        [void]$script:Fails.Add("$Name $Detail")
        Write-Host "FAIL  $Name  $Detail" -ForegroundColor Red
        Write-Host ("::error title={0}::{1}" -f ($Name -replace '[:,]', ' '), ($Detail -replace '[\r\n]+', ' | '))
    }
}
function Section([string]$t) { Write-Host "`n################ $t" -ForegroundColor Cyan }
function Get-Reg($p, $n) { try { (Get-ItemProperty -Path $p -Name $n -ErrorAction Stop).$n } catch { $null } }
function Get-TcpPorts { @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -notin '127.0.0.1','::1' -and $_.LocalPort -lt 49152 } | Select-Object -ExpandProperty LocalPort -Unique | Sort-Object) }

# Runs a toolkit script, echoes its output, returns it, and fails on toolkit errors ([x]) or PowerShell errors
function Invoke-Tool([string]$Label, [scriptblock]$Block) {
    Section $Label
    $out = @(& $Block *>&1)
    $errs = @(); $lines = @()
    foreach ($o in $out) {
        if ($o -is [System.Management.Automation.ErrorRecord]) { $errs += "$($o.Exception.Message) @ $($o.InvocationInfo.ScriptName):$($o.InvocationInfo.ScriptLineNumber)"; Write-Host "ERR  $($errs[-1])" -ForegroundColor Red }
        else { $lines += "$o"; Write-Host "$o" }
    }
    $tkErr = @($lines | Where-Object { $_ -match '^\[x\]' })
    Check "$Label - no toolkit errors" ($tkErr.Count -eq 0) ($tkErr -join ' || ')
    Check "$Label - no PowerShell errors" ($errs.Count -eq 0) (($errs | Select-Object -First 5) -join ' || ')
    return ,$lines
}

$os = Get-CimInstance Win32_OperatingSystem
Write-Host "::notice title=OS::$($os.Caption) build $($os.BuildNumber), PowerShell $($PSVersionTable.PSVersion)"
Section "Host: $($os.Caption) build $($os.BuildNumber)"

# ------------------------------------------------------------------ preflight
Section 'Preflight'
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $repo 'tools\Test-BlueTeamToolkit.ps1')
Check 'Preflight (syntax + AMSI) passes' ($LASTEXITCODE -eq 0)

# ------------------------------------------------------------------ make the box vulnerable
Section 'Weaken the box (simulate a competition image)'
Set-NetFirewallProfile -All -Enabled False
New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -Force | Out-Null
Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -Name UseLogonCredential -Value 1 -Type DWord
New-Item 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe' -Force | Out-Null
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe' -Name Debugger -Value 'C:\Windows\System32\cmd.exe'
Set-Service RemoteRegistry -StartupType Automatic; Start-Service RemoteRegistry -ErrorAction SilentlyContinue
Start-Service Spooler -ErrorAction SilentlyContinue

# a "scored service": plain TCP listener on 8088 in a separate process
$listener = Start-Process powershell.exe -PassThru -WindowStyle Hidden -ArgumentList '-NoProfile', '-Command', '$l=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Any,8088);$l.Start();while($true){$c=$l.AcceptTcpClient();$c.Close()}'
Start-Sleep 3

$before = [ordered]@{
    Smb1        = (Get-SmbServerConfiguration).EnableSMB1Protocol
    RemoteReg   = (Get-Service RemoteRegistry).StartType
    Spooler     = (Get-Service Spooler).StartType
    SpoolerRun  = (Get-Service Spooler).Status
    FwEnabled   = @(Get-NetFirewallProfile | Where-Object Enabled).Count
    PsV2        = $(try { (Get-WindowsFeature PowerShell-V2).Installed } catch { $null })
    Ports       = Get-TcpPorts
    SecLogSize  = (Get-WinEvent -ListLog Security).MaximumSizeInBytes
    TaskSchedOn = (Get-WinEvent -ListLog 'Microsoft-Windows-TaskScheduler/Operational').IsEnabled
}
$before.GetEnumerator() | ForEach-Object { Write-Host ("  before {0,-12} = {1}" -f $_.Key, ($_.Value -join ',')) }
Check 'Test listener on 8088 is up' ($before.Ports -contains 8088)

# ------------------------------------------------------------------ hardening: audit
$null = Invoke-Tool 'Hardening AUDIT' { & "$S\Invoke-BlueTeamHardening.ps1" }
Check 'Audit: WDigest untouched' ((Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential') -eq 1)
Check 'Audit: firewall untouched' (@(Get-NetFirewallProfile | Where-Object Enabled).Count -eq 0)
Check 'Audit: RemoteRegistry untouched' ((Get-Service RemoteRegistry).StartType -eq 'Automatic')
$auditDir = Get-ChildItem 'C:\BlueTeam\backups' -Directory | Where-Object Name -match 'harden-audit$' | Select-Object -Last 1
$auditChanges = @(Get-Content (Join-Path $auditDir.FullName 'changes.json') -Raw | ConvertFrom-Json | ForEach-Object { $_ })
Check 'Audit: changes.json lists planned changes, none applied' ($auditChanges.Count -gt 5 -and -not ($auditChanges | Where-Object Applied)) "count=$($auditChanges.Count)"

# ------------------------------------------------------------------ hardening: apply
Start-Sleep 1
$null = Invoke-Tool 'Hardening APPLY' { & "$S\Invoke-BlueTeamHardening.ps1" -Apply }
$smb = Get-SmbServerConfiguration
Check 'SMBv1 disabled' (-not $smb.EnableSMB1Protocol)
Check 'SMB signing enabled' ([bool]$smb.EnableSecuritySignature)
Check 'LLMNR disabled' ((Get-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast') -eq 0)
Check 'WDigest off' ((Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential') -eq 0)
Check 'NoLMHash' ((Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'NoLMHash') -eq 1)
Check 'RestrictAnonymous' ((Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RestrictAnonymous') -eq 1)
Check 'RDP NLA' ((Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication') -eq 1)
Check 'sethc IFEO debugger removed' ($null -eq (Get-Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe' 'Debugger'))
Check 'RemoteRegistry disabled + stopped' ((Get-Service RemoteRegistry).StartType -eq 'Disabled' -and (Get-Service RemoteRegistry).Status -eq 'Stopped')
Check 'Spooler disabled (no print role)' ((Get-Service Spooler).StartType -eq 'Disabled')
Check 'All firewall profiles enabled' (@(Get-NetFirewallProfile | Where-Object Enabled).Count -eq 3)
Check 'Allow rule created for listener 8088' ([bool](Get-NetFirewallRule -Name 'BlueTeam-Allow-TCP-8088' -ErrorAction SilentlyContinue))
Check 'ICMP echo allow rule' ([bool](Get-NetFirewallRule -Name 'BlueTeam-Allow-ICMPv4-Echo' -ErrorAction SilentlyContinue))
Check 'Backdoor block rule 4444' ([bool](Get-NetFirewallRule -Name 'BlueTeam-Block-TCP-4444' -ErrorAction SilentlyContinue))
Check 'Firewall logging on' (@(Get-NetFirewallProfile | Where-Object { $_.LogBlocked -eq 'True' }).Count -eq 3)
$after = Get-TcpPorts
$lost = @($before.Ports | Where-Object { $after -notcontains $_ })
Check 'UPTIME: every pre-existing TCP listener still listening' ($lost.Count -eq 0) "lost: $($lost -join ',')"
Check 'UPTIME: test service process still alive' (-not $listener.HasExited)
$c = New-Object Net.Sockets.TcpClient; try { $c.Connect('127.0.0.1', 8088); $ok = $c.Connected } catch { $ok = $false } finally { $c.Close() }
Check 'UPTIME: test service accepts connections' $ok
if ($before.PsV2) { Check 'PowerShell 2.0 engine removed (2022)' (-not (Get-WindowsFeature PowerShell-V2).Installed) }

# ------------------------------------------------------------------ logging
Start-Sleep 1
$null = Invoke-Tool 'Logging APPLY (WEF collector)' { & "$S\Enable-BlueTeamLogging.ps1" -Apply -WefRole Collector }
$ap = (& auditpol /get /subcategory:'{0CCE922B-69AE-11D9-BED3-505054503030}') -join ' '
Check 'Audit: process creation success' ($ap -match 'Success')
$ap2 = (& auditpol /get /subcategory:'{0CCE9227-69AE-11D9-BED3-505054503030}') -join ' '
Check 'Audit: other object access (sched tasks)' ($ap2 -match 'Success')
Check 'Command line in 4688' ((Get-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled') -eq 1)
Check 'Script block logging' ((Get-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging') -eq 1)
Check 'Transcription dir' ((Get-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription' 'OutputDirectory') -eq 'C:\BlueTeam\transcripts')
Check 'TaskScheduler operational log enabled' ((Get-WinEvent -ListLog 'Microsoft-Windows-TaskScheduler/Operational').IsEnabled)
Check 'Security log >= 1 GB' ((Get-WinEvent -ListLog Security).MaximumSizeInBytes -ge 1GB)
Check 'BlueTeam event log exists' ([bool](Get-WinEvent -ListLog BlueTeam -ErrorAction SilentlyContinue))
& wecutil gs BlueTeam-Forwarded *> $null
Check 'WEF subscription created' ($LASTEXITCODE -eq 0)
Start-Sleep 1
$null = Invoke-Tool 'Logging APPLY (WEF forwarder -> self)' { & "$S\Enable-BlueTeamLogging.ps1" -Apply -WefRole Forwarder -CollectorFqdn $env:COMPUTERNAME }
Check 'Forwarder SubscriptionManager set' ([bool](Get-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager' '1'))
Check 'NETWORK SERVICE in Event Log Readers' (((& net localgroup 'Event Log Readers') -join ' ') -match 'NETWORK SERVICE')
Check 'Security channel readable by NETWORK SERVICE' (((& wevtutil gl Security) -join ' ') -match 'S-1-5-20')
Check 'WinRM running after forwarder setup' ((Get-Service WinRM).Status -eq 'Running')

# ------------------------------------------------------------------ monitor
$udpFile = 'C:\BlueTeam\ci-syslog.txt'
$udpJob = Start-Job -ScriptBlock {
    param($f)
    $u = New-Object Net.Sockets.UdpClient(5514); $ep = New-Object Net.IPEndPoint([Net.IPAddress]::Any, 0)
    while ($true) { $b = $u.Receive([ref]$ep); Add-Content -Path $f -Value ([Text.Encoding]::UTF8.GetString($b)) }
} -ArgumentList $udpFile
Start-Sleep 2
$null = Invoke-Tool 'Monitor INSTALL (baseline + hunt)' { & "$S\BlueTeam-Monitor.ps1" -Install -SyslogServer 127.0.0.1 -SyslogPort 5514 }
Check 'Monitor scheduled task registered' ([bool](Get-ScheduledTask -TaskName 'BlueTeam-Monitor' -ErrorAction SilentlyContinue))
Check 'Baseline snapshot written' (Test-Path 'C:\BlueTeam\state\snapshot.json')
Check 'Toolkit copied to C:\BlueTeam\bin (incl. detections)' ((Test-Path 'C:\BlueTeam\bin\scripts\BlueTeam-Monitor.ps1') -and (Test-Path 'C:\BlueTeam\bin\config\detections.json'))
Check 'Hunt flagged the shell listening on 8088' (((Get-Content 'C:\BlueTeam\alerts\alerts.jsonl' -ErrorAction SilentlyContinue) -join ' ') -match 'HuntListener')

Section 'Simulate red team activity'
Start-Sleep 2
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Start-Sleep 1'))
$act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -WindowStyle Hidden -EncodedCommand $enc"
Register-ScheduledTask -TaskName 'EvilUpdater' -Action $act -Trigger (New-ScheduledTaskTrigger -Daily -At 3am) -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
$pw = 'Ci!' + [guid]::NewGuid().ToString('N').Substring(0, 16) + 'aZ9'
& net user bt_evil $pw /add | Out-Null
& net localgroup Administrators bt_evil /add | Out-Null
New-Service -Name 'BTEvilSvc' -BinaryPathName 'C:\Users\Public\evil.exe' -StartupType Manual | Out-Null
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'EvilRun' -Value 'C:\Users\Public\evil.exe'
& cmd.exe /c "echo certutil -urlcache -split -f http://127.0.0.1/x.exe C:\Users\Public\x.exe" | Out-Null
& wevtutil cl 'Windows PowerShell'
Set-NetFirewallProfile -Profile Public -Enabled False
Start-Sleep 5

$null = Invoke-Tool 'Monitor pass after attacks' { & "$S\BlueTeam-Monitor.ps1" -Once -SyslogServer 127.0.0.1 -SyslogPort 5514 }
$alerts = @(Get-Content 'C:\BlueTeam\alerts\alerts.jsonl' | ForEach-Object { $_ | ConvertFrom-Json })
$rules = @($alerts | Select-Object -ExpandProperty rule -Unique)
Write-Host "Rules fired: $($rules -join ', ')"
function HasAlert([string]$rule, [string]$text) { [bool]($alerts | Where-Object { $_.rule -eq $rule -and ("$($_.title) $($_.detail)" -match $text) }) }
Check 'Detect: new scheduled task (snapshot diff, Critical)' ([bool]($alerts | Where-Object { $_.rule -eq 'NewScheduledTask' -and $_.title -match 'EvilUpdater' -and $_.severity -eq 'Critical' }))
Check 'Detect: scheduled task created event (4698/106)' (HasAlert 'ScheduledTaskEvent' 'EvilUpdater')
Check 'Detect: user created (4720)' (HasAlert 'UserCreated' 'bt_evil')
Check 'Detect: admin group add (4732)' (HasAlert 'GroupMemberAdded' 'Administrators')
Check 'Detect: new local admin (snapshot)' (HasAlert 'NewAdmin' 'bt_evil')
Check 'Detect: service installed (7045)' (HasAlert 'ServiceInstalled' 'BTEvilSvc')
Check 'Detect: new service (snapshot)' (HasAlert 'NewService' 'BTEvilSvc')
Check 'Detect: Run key autorun' (HasAlert 'NewAutorun' 'EvilRun')
Check 'Detect: suspicious command line (4688)' (HasAlert 'SuspiciousProcess' 'certutil')
Check 'Detect: event log cleared (104)' (HasAlert 'LogCleared' '.')
Check 'Detect: firewall profile disabled' (HasAlert 'FirewallProfileChanged' 'Public')
Check 'Alerts written to BlueTeam event log' (@(Get-WinEvent -LogName BlueTeam -MaxEvents 5 -ErrorAction SilentlyContinue).Count -gt 0)
$sys = (Get-Content $udpFile -ErrorAction SilentlyContinue) -join "`n"
Check 'Syslog: heartbeat received' ($sys -match '"rule":"Heartbeat"')
Check 'Syslog: alerts received' ($sys -match 'EvilUpdater')
Set-NetFirewallProfile -Profile Public -Enabled True

Section 'Monitor as SYSTEM via scheduled task'
Start-ScheduledTask -TaskName 'BlueTeam-Monitor'
$deadline = (Get-Date).AddSeconds(240)
do { Start-Sleep 5; $ti = Get-ScheduledTaskInfo -TaskName 'BlueTeam-Monitor'; $st = (Get-ScheduledTask -TaskName 'BlueTeam-Monitor').State } while ($st -eq 'Running' -and (Get-Date) -lt $deadline)
Check 'Scheduled monitor run as SYSTEM succeeded' ($ti.LastTaskResult -eq 0) "LastTaskResult=$($ti.LastTaskResult) state=$st"

# ------------------------------------------------------------------ collector
Section 'Collector'
$colJob = Start-Job -ScriptBlock { param($p) & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $p -Port 5515 -OpenFirewall -AllowedSources 127.0.0.1 } -ArgumentList "$S\BlueTeam-Collector.ps1"
Start-Sleep 8
$null = Invoke-Tool 'Monitor pass -> collector' { & "$S\BlueTeam-Monitor.ps1" -Once -SyslogServer 127.0.0.1 -SyslogPort 5515 }
Start-Sleep 4
$udp = New-Object Net.Sockets.UdpClient
$msg = [Text.Encoding]::UTF8.GetBytes('<26>1 2026-01-01T00:00:00Z TESTHOST BlueTeam - ALERT - {"time":"2026-01-01T00:00:00Z","eventTime":"2026-01-01T00:00:00Z","host":"TESTHOST","severity":"High","rule":"CiTest","title":"collector test","detail":"x","source":"CI"}')
[void]$udp.Send($msg, $msg.Length, '127.0.0.1', 5515); $udp.Close()
Start-Sleep 4
Receive-Job $colJob | Out-Host
Stop-Job $colJob
$central = (Get-Content 'C:\BlueTeam\central\all.jsonl' -ErrorAction SilentlyContinue) -join "`n"
Check 'Collector stored alerts in all.jsonl' ($central -match 'CiTest')
Check 'Collector wrote per-host log' (Test-Path 'C:\BlueTeam\central\TESTHOST.log')
$null = Invoke-Tool 'Collector SUMMARY' { & "$S\BlueTeam-Collector.ps1" -Summary }

# ------------------------------------------------------------------ restore
$null = Invoke-Tool 'Restore LIST' { & "$S\Restore-BlueTeam.ps1" -List }
$sessions = Get-ChildItem 'C:\BlueTeam\backups' -Directory | Where-Object Name -match '-apply$' | Sort-Object Name -Descending
foreach ($sess in $sessions) { $null = Invoke-Tool "Restore $($sess.Name)" { & "$S\Restore-BlueTeam.ps1" -BackupPath $sess.FullName } }
$smb = Get-SmbServerConfiguration
Check 'Restore: SMBv1 back to original' ($smb.EnableSMB1Protocol -eq $before.Smb1)
Check 'Restore: WDigest back to 1' ((Get-Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential') -eq 1)
Check 'Restore: RemoteRegistry start type' ((Get-Service RemoteRegistry).StartType -eq $before.RemoteReg) "now $((Get-Service RemoteRegistry).StartType)"
Check 'Restore: Spooler start type + running' ((Get-Service Spooler).StartType -eq $before.Spooler -and (Get-Service Spooler).Status -eq $before.SpoolerRun)
Check 'Restore: firewall profiles back off' (@(Get-NetFirewallProfile | Where-Object Enabled).Count -eq $before.FwEnabled)
Check 'Restore: BlueTeam firewall rules removed' (@(Get-NetFirewallRule -Name 'BlueTeam-*' -ErrorAction SilentlyContinue).Count -eq 0)
Check 'Restore: IFEO value restored' ((Get-Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe' 'Debugger') -eq 'C:\Windows\System32\cmd.exe')
Check 'Restore: Security log size' ((Get-WinEvent -ListLog Security).MaximumSizeInBytes -eq $before.SecLogSize)
Check 'Restore: TaskScheduler log state' ((Get-WinEvent -ListLog 'Microsoft-Windows-TaskScheduler/Operational').IsEnabled -eq $before.TaskSchedOn)
Check 'Restore: WEF subscription removed' ($(& wecutil gs BlueTeam-Forwarded *> $null; $LASTEXITCODE -ne 0))
if ($before.PsV2) { Check 'Restore: PowerShell 2.0 feature back' ((Get-WindowsFeature PowerShell-V2).Installed) }
$null = Invoke-Tool 'Monitor UNINSTALL' { & "$S\BlueTeam-Monitor.ps1" -Uninstall }
Check 'Monitor task removed' (-not (Get-ScheduledTask -TaskName 'BlueTeam-Monitor' -ErrorAction SilentlyContinue))

# ------------------------------------------------------------------ result
Stop-Job $udpJob -ErrorAction SilentlyContinue
if (-not $listener.HasExited) { Stop-Process -Id $listener.Id -Force }
$summary = "$($script:Pass) passed, $($script:Fails.Count) failed on $($os.Caption) build $($os.BuildNumber)"
Section $summary
if ($env:GITHUB_STEP_SUMMARY) {
    Add-Content $env:GITHUB_STEP_SUMMARY "### $summary"
    foreach ($f in $script:Fails) { Add-Content $env:GITHUB_STEP_SUMMARY "- FAIL: $f" }
}
if ($script:Fails.Count) { Write-Host "::error title=Summary::$summary"; exit 1 } else { Write-Host "::notice title=Summary::$summary"; exit 0 }
