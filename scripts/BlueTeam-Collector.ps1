#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Central console for the BlueTeam toolkit: receives alerts from every server's
    BlueTeam-Monitor over syslog (UDP), stores them, and flags hosts that go silent.

.DESCRIPTION
    Works in domain AND workgroup networks (no authentication needed - it is UDP syslog).
    Run it on whichever box the team watches (a jump host, the WEF collector, a laptop).

      * Live, colour-coded alert feed from all hosts
      * Stores everything in C:\BlueTeam\central\all.jsonl and <host>.log
      * Heartbeat tracking: if a monitor is killed / a host goes down you get a
        HOST SILENT warning after -SilentMinutes
      * Non-BlueTeam syslog (firewalls, Linux boxes) is stored as raw lines too
      * -Summary  prints counts per host/severity and the latest critical alerts
      * -ShowForwarded tails the WEF "ForwardedEvents" log on a WEF collector

.EXAMPLE
    .\BlueTeam-Collector.ps1 -OpenFirewall -AllowedSources 10.0.0.0/24
.EXAMPLE
    .\BlueTeam-Collector.ps1 -Summary
.EXAMPLE
    .\BlueTeam-Collector.ps1 -ShowForwarded
#>
[CmdletBinding(DefaultParameterSetName='Listen')]
param(
    [Parameter(ParameterSetName='Listen')][int]$Port = 514,
    [Parameter(ParameterSetName='Listen')][switch]$OpenFirewall,
    [Parameter(ParameterSetName='Listen')][string[]]$AllowedSources = @('Any'),
    [Parameter(ParameterSetName='Listen')][int]$SilentMinutes = 6,
    [Parameter(ParameterSetName='Listen')][ValidateSet('Info','Low','Medium','High','Critical')][string]$MinSeverity = 'Low',
    [Parameter(ParameterSetName='Summary')][switch]$Summary,
    [Parameter(ParameterSetName='Forwarded')][switch]$ShowForwarded
)

$ErrorActionPreference = 'Continue'
. (Join-Path $PSScriptRoot '..\lib\BlueTeam.Common.ps1')
Assert-BTAdmin
Initialize-BTDirectories
$Central = Join-Path $script:BTRoot 'central'
$AllFile = Join-Path $Central 'all.jsonl'
$Rank  = @{ Info=0; Low=1; Medium=2; High=3; Critical=4 }
$Color = @{ Info='Gray'; Low='DarkCyan'; Medium='Yellow'; High='Red'; Critical='Magenta' }

# ------------------------------------------------------------------ summary
if ($Summary) {
    if (-not (Test-Path $AllFile)) { Write-BT "No alerts collected yet ($AllFile)." -Level Warn; return }
    $alerts = Get-Content $AllFile | ForEach-Object { try { $_ | ConvertFrom-Json } catch {} } | Where-Object { $_ -and $_.rule -ne 'Heartbeat' }
    Write-BT 'Alerts by host and severity' -Level Head
    $alerts | Group-Object host | Sort-Object Name | ForEach-Object {
        $h = $_.Name; $g = $_.Group
        $c = foreach ($s in 'Critical','High','Medium','Low','Info') { '{0}={1}' -f $s, @($g | Where-Object severity -eq $s).Count }
        Write-Host ("  {0,-20} {1}" -f $h, ($c -join '  '))
    }
    Write-BT 'Top rules' -Level Head
    $alerts | Group-Object rule | Sort-Object Count -Descending | Select-Object -First 15 | ForEach-Object { Write-Host ("  {0,6}  {1}" -f $_.Count, $_.Name) }
    Write-BT 'Latest 25 High/Critical' -Level Head
    $alerts | Where-Object { $_.severity -in 'High','Critical' } | Select-Object -Last 25 | ForEach-Object {
        Write-Host ("  {0} {1,-15} [{2}] {3} | {4}" -f ([datetime]$_.eventTime).ToString('MM-dd HH:mm:ss'), $_.host, $_.severity, $_.title, $_.detail) -ForegroundColor $Color[[string]$_.severity]
    }
    return
}

# ------------------------------------------------------------------ WEF forwarded events
if ($ShowForwarded) {
    Write-BT 'Tailing ForwardedEvents (Ctrl+C to stop)' -Level Head
    $since = (Get-Date).AddMinutes(-15)
    while ($true) {
        $ev = @(Get-WinEvent -FilterHashtable @{ LogName='ForwardedEvents'; StartTime=$since } -ErrorAction SilentlyContinue | Sort-Object TimeCreated)
        foreach ($e in $ev) {
            $c = if ($e.Level -le 2) { 'Red' } elseif ($e.Level -eq 3) { 'Yellow' } else { 'Gray' }
            $msg = ("$($e.Message)" -split "`r?`n")[0]
            Write-Host ("{0} {1,-20} {2,-40} {3,5} {4}" -f $e.TimeCreated.ToString('HH:mm:ss'), $e.MachineName, $e.LogName, $e.Id, $msg) -ForegroundColor $c
        }
        if ($ev.Count) { $since = $ev[-1].TimeCreated.AddMilliseconds(1) }
        Start-Sleep -Seconds 5
    }
}

# ------------------------------------------------------------------ syslog listener
if ($OpenFirewall) {
    $rn = "BlueTeam-Collector-UDP-$Port"
    if (-not (Get-NetFirewallRule -Name $rn -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -Name $rn -DisplayName "BlueTeam Collector syslog UDP $Port" -Group 'BlueTeam' -Direction Inbound -Action Allow -Protocol UDP -LocalPort $Port -RemoteAddress $AllowedSources -Profile Any | Out-Null
        Write-BT "Firewall: allowed inbound UDP/$Port from $($AllowedSources -join ', ')" -Level Ok
    }
}

$udp = $null
try {
    $udp = New-Object System.Net.Sockets.UdpClient($Port)
} catch {
    Write-BT "Cannot bind UDP/$Port : $($_.Exception.Message). Is another syslog server running? Try -Port 5514 (and the same -SyslogPort on monitors)." -Level Error
    return
}
$udp.Client.ReceiveTimeout = 2000
$remote = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
$lastSeen = @{}; $silent = @{}; $lastCheck = Get-Date
Write-BT "BlueTeam collector listening on UDP/$Port - alerts >= $MinSeverity. Ctrl+C to stop." -Level Head
Write-BT "Storing to $Central" -Level Info

try {
    while ($true) {
        $data = $null
        try { $data = $udp.Receive([ref]$remote) } catch [System.Net.Sockets.SocketException] { } catch { }
        if ($data) {
            $text = [Text.Encoding]::UTF8.GetString($data)
            $src = $remote.Address.ToString()
            $i = $text.IndexOf('{')
            $a = $null
            if ($i -ge 0) { try { $a = $text.Substring($i) | ConvertFrom-Json } catch { $a = $null } }
            if ($a -and $a.host) {
                $h = [string]$a.host
                $lastSeen[$h] = Get-Date
                if ($silent[$h]) { $silent[$h] = $false; Write-Host ("{0} [RECOVER ] {1} is reporting again" -f (Get-Date -Format 'HH:mm:ss'), $h) -ForegroundColor Green }
                $a | Add-Member -NotePropertyName srcIp -NotePropertyValue $src -Force
                if ($a.rule -eq 'Heartbeat') { continue }
                $json = $a | ConvertTo-Json -Compress
                Add-Content -Path $AllFile -Value $json -Encoding UTF8
                $sev = [string]$a.severity; if (-not $Rank.ContainsKey($sev)) { $sev = 'Info' }
                $line = "{0} {1,-15} [{2,-8}] {3,-24} {4} | {5}" -f ([datetime]$a.eventTime).ToString('HH:mm:ss'), $h, $sev.ToUpper(), $a.rule, $a.title, $a.detail
                $safeHost = $h -replace '[^\w.-]', '_'
                Add-Content -Path (Join-Path $Central "$safeHost.log") -Value $line -Encoding UTF8
                if ($Rank[$sev] -ge $Rank[$MinSeverity]) {
                    Write-Host $line -ForegroundColor $Color[$sev]
                    if ($sev -eq 'Critical') { [console]::Beep(1000, 150) }
                }
            } else {
                Add-Content -Path (Join-Path $Central 'raw-syslog.log') -Value ("{0} {1} {2}" -f (Get-Date -Format s), $src, $text.Trim()) -Encoding UTF8
            }
        }
        if (((Get-Date) - $lastCheck).TotalSeconds -ge 30) {
            $lastCheck = Get-Date
            foreach ($h in @($lastSeen.Keys)) {
                $mins = ((Get-Date) - $lastSeen[$h]).TotalMinutes
                if ($mins -ge $SilentMinutes -and -not $silent[$h]) {
                    $silent[$h] = $true
                    $msg = "HOST SILENT: no heartbeat from $h for $([int]$mins) min - monitor killed, host down, or network blocked!"
                    Write-Host ("{0} [CRITICAL] {1}" -f (Get-Date -Format 'HH:mm:ss'), $msg) -ForegroundColor Magenta
                    Add-Content -Path $AllFile -Value (([ordered]@{ time=(Get-Date).ToString('o'); eventTime=(Get-Date).ToString('o'); host=$h; severity='Critical'; rule='HostSilent'; title=$msg; detail=''; source='Collector' }) | ConvertTo-Json -Compress) -Encoding UTF8
                }
            }
        }
    }
} finally {
    if ($udp) { $udp.Close() }
}
