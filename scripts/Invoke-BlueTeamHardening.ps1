#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Uptime-safe hardening for Windows Server 2022 / 2025 (blue team competitions).

.DESCRIPTION
    Hardens commonly abused protocols, ports and services WITHOUT touching anything that a
    scoring engine is likely to check (IIS, DNS, AD DS, SQL, SMB file sharing, RDP, WinRM,
    FTP, SSH, DHCP, SMTP ...).

    Design rules:
      * Default is AUDIT mode - it only reports. Add -Apply to make changes.
      * Every change is recorded and reversible with Restore-BlueTeam.ps1.
      * The firewall is never switched to "block" in a way that can drop a service that is
        currently listening: if a profile is OFF, allow rules are created for every current
        listener (plus ICMP echo) BEFORE the profile is turned on.
      * Anything that can break legacy clients (SMB signing required, NTLMv1 refusal,
        TLS 1.0/1.1 off, NetBIOS off, LSA protection) is opt-in.

.EXAMPLE
    .\Invoke-BlueTeamHardening.ps1                  # audit only, shows what would change
.EXAMPLE
    .\Invoke-BlueTeamHardening.ps1 -Apply           # apply safe defaults
.EXAMPLE
    .\Invoke-BlueTeamHardening.ps1 -Apply -ExcludeServices Spooler -RequireSmbSigning
#>
[CmdletBinding()]
param(
    [switch]$Apply,

    # Services you need to keep (e.g. a scored print server) - never touched.
    [string[]]$ExcludeServices = @(),

    [switch]$SkipFirewall,
    [switch]$SkipServices,
    [switch]$SkipDefender,

    # Opt-in items that can break old clients / need a reboot
    [switch]$RequireSmbSigning,
    [switch]$StrictNTLM,
    [switch]$DisableLegacyTLS,
    [switch]$DisableNetBIOS,
    [switch]$EnableLsaProtection,
    [switch]$RemoveDefenderExclusions,

    # Do not add block rules for known backdoor ports
    [switch]$NoBackdoorPortBlocks
)

$ErrorActionPreference = 'Continue'
. (Join-Path $PSScriptRoot '..\lib\BlueTeam.Common.ps1')
Assert-BTAdmin
Initialize-BTDirectories
$session = Start-BTSession -Name 'harden' -Apply:$Apply
$os = Get-BTOSInfo

# Services that scoring engines commonly check. We never modify these, only report them.
$ProtectedServices = @('W3SVC','WAS','FTPSVC','DNS','NTDS','Netlogon','Kdc','DFSR','LanmanServer','LanmanWorkstation',
    'TermService','WinRM','sshd','DHCPServer','SMTPSVC','MSSQLSERVER','SQLSERVERAGENT','MSExchangeIS','MSExchangeTransport',
    'IISADMIN','CertSvc','W32Time','SNMP','MySQL','MySQL80','postgresql-x64-16','Apache2.4','nginx')

# =====================================================================================
# 0. Snapshot / backups
# =====================================================================================
Write-BT 'Snapshot of current state' -Level Head
$listeners = @(Get-BTListeningPorts)
$listeners | Export-Csv -Path (Join-Path $session 'listening-ports.csv') -NoTypeInformation
Get-CimInstance Win32_Service | Select-Object Name, DisplayName, State, StartMode, StartName, PathName |
    Export-Csv -Path (Join-Path $session 'services.csv') -NoTypeInformation
& netsh advfirewall export (Join-Path $session 'firewall-policy.wfw') | Out-Null
& auditpol /backup /file:(Join-Path $session 'auditpol-before.csv') | Out-Null
Write-BT ("{0} non-loopback listeners recorded:" -f $listeners.Count) -Level Info
$listeners | ForEach-Object { Write-BT ("  {0,-4} {1,-6} {2}" -f $_.Protocol, $_.Port, $_.Process) -Level Skip }

# =====================================================================================
# 1. SMB
# =====================================================================================
Write-BT 'SMB hardening' -Level Head
$smb = Get-SmbServerConfiguration
function Set-BTSmb([string]$Setting, [bool]$Value, [string]$Reason) {
    $cur = [bool]$smb.$Setting
    if ($cur -eq $Value) { Write-BT "OK      $Reason" -Level Ok; return }
    $sb = [scriptblock]::Create("Set-SmbServerConfiguration -$Setting `$$Value -Force -Confirm:`$false")
    [void](Invoke-BTAction -Description "$Reason [$Setting $cur -> $Value]" -Action $sb -Undo @{ Kind='SmbServer'; Name=$Setting; OldValue=$cur })
}
Set-BTSmb 'EnableSMB1Protocol' $false 'Disable SMBv1 (EternalBlue / WannaCry class bugs)'
Set-BTSmb 'EnableSecuritySignature' $true 'Enable (negotiate) SMB signing'
if ($RequireSmbSigning) { Set-BTSmb 'RequireSecuritySignature' $true 'Require SMB signing (blocks relay attacks)' }
elseif (-not $smb.RequireSecuritySignature) {
    Add-BTFinding 'SMB' 'SMB signing is not required (NTLM relay possible).' 'Low' 'Re-run with -RequireSmbSigning once you confirm all clients sign (all Windows clients since Vista do).'
}
Set-BTRegistry 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' 'RestrictNullSessAccess' 1 -Reason 'Restrict anonymous (null session) access to shares/pipes'
Set-BTRegistry 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' 'AllowInsecureGuestAuth' 0 -Reason 'Block insecure guest SMB logons (client side)'

# =====================================================================================
# 2. Name resolution poisoning (Responder / mitm6 style attacks)
# =====================================================================================
Write-BT 'Name-resolution poisoning' -Level Head
Set-BTRegistry 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast' 0 -Reason 'Disable LLMNR'
if ($DisableNetBIOS) {
    Set-BTRegistry 'HKLM:\SYSTEM\CurrentControlSet\Services\NetBT\Parameters' 'NodeType' 2 -Reason 'NetBIOS P-node (no broadcast name queries)'
    Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | ForEach-Object {
        $nic = $_
        if ($nic.TcpipNetbiosOptions -ne 2) {
            $idx = $nic.Index; $old = $nic.TcpipNetbiosOptions
            $sb = [scriptblock]::Create("Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'Index=$idx' | Invoke-CimMethod -MethodName SetTcpipNetbios -Arguments @{TcpipNetbiosOptions=[uint32]2} | Out-Null")
            [void](Invoke-BTAction -Description "Disable NetBIOS over TCP/IP on '$($nic.Description)'" -Action $sb -Undo @{ Kind='NetBIOS'; Index=$idx; OldValue=$old })
        }
    }
}

# =====================================================================================
# 3. Credential protection
# =====================================================================================
Write-BT 'Credential protection' -Level Head
$lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
Set-BTRegistry 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential' 0 -Reason 'WDigest: no cleartext passwords in LSASS'
Set-BTRegistry $lsa 'NoLMHash' 1 -Reason 'Do not store LM hashes'
Set-BTRegistry $lsa 'RestrictAnonymousSAM' 1 -Reason 'No anonymous SAM account enumeration'
Set-BTRegistry $lsa 'RestrictAnonymous' 1 -Reason 'No anonymous enumeration of shares'
Set-BTRegistry $lsa 'EveryoneIncludesAnonymous' 0 -Reason 'Everyone group does not include Anonymous'
$curLm = Get-BTRegValue $lsa 'LmCompatibilityLevel'
$targetLm = if ($StrictNTLM) { 5 } else { 3 }
if (-not $curLm -or [int]$curLm.Value -lt $targetLm) {
    Set-BTRegistry $lsa 'LmCompatibilityLevel' $targetLm -Reason "LAN Manager auth level $targetLm (send NTLMv2 only$(if($StrictNTLM){', refuse LM/NTLMv1'}))"
} else { Write-BT "OK      LmCompatibilityLevel is $($curLm.Value)" -Level Ok }
if ($EnableLsaProtection) {
    Set-BTRegistry $lsa 'RunAsPPL' 1 -Reason 'LSA protection (RunAsPPL) - takes effect after REBOOT'
} else {
    $ppl = Get-BTRegValue $lsa 'RunAsPPL'
    if (-not $ppl -or [int]$ppl.Value -eq 0) { Add-BTFinding 'LSA' 'LSA protection (RunAsPPL) is off - mimikatz can read LSASS.' 'Medium' 'Use -EnableLsaProtection and reboot during a quiet window.' }
}
# Cached logons: keep a few so admins can still log in if the DC is down
$cached = Get-BTRegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'CachedLogonsCount'
if ($cached -and [int]$cached.Value -gt 4) {
    Set-BTRegistry 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'CachedLogonsCount' '4' -Type String -Reason 'Reduce cached domain credentials to 4'
}

# Guest account
try {
    $guest = Get-CimInstance Win32_UserAccount -Filter "SID LIKE 'S-1-5-%-501'" -ErrorAction Stop | Select-Object -First 1
    if ($guest -and -not $guest.Disabled) {
        $n = $guest.Name
        $dom = if ($os.IsDC) { ' /domain' } else { '' }
        [void](Invoke-BTAction -Description "Disable the built-in Guest account ($n)" `
            -Action ([scriptblock]::Create("& net user `"$n`" /active:no$dom | Out-Null")) `
            -Undo @{ Kind='Command'; Undo="& net user `"$n`" /active:yes$dom | Out-Null" })
    } else { Write-BT 'OK      Guest account disabled' -Level Ok }
} catch { Write-BT "Could not query Guest account: $($_.Exception.Message)" -Level Warn }

# Local admin token filter (pass-the-hash with local accounts) - report only, can break scoring
$tf = Get-BTRegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'LocalAccountTokenFilterPolicy'
if ($tf -and [int]$tf.Value -eq 1) {
    Add-BTFinding 'Accounts' 'LocalAccountTokenFilterPolicy=1: remote admin with local accounts (pass-the-hash) is allowed.' 'Medium' 'Set to 0 if no scoring check uses a LOCAL admin account remotely.'
}
$uac = Get-BTRegValue 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
if ($uac -and [int]$uac.Value -eq 0) {
    Set-BTRegistry 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA' 1 -Reason 'Re-enable UAC (was disabled; takes effect after reboot)'
}

# =====================================================================================
# 4. RDP (kept ON - only tightened)
# =====================================================================================
Write-BT 'RDP' -Level Head
$rdp = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
Set-BTRegistry $rdp 'UserAuthentication' 1 -Reason 'Require Network Level Authentication for RDP'
Set-BTRegistry $rdp 'SecurityLayer' 2 -Reason 'RDP uses TLS security layer'
Set-BTRegistry $rdp 'MinEncryptionLevel' 3 -Reason 'RDP high encryption'

# =====================================================================================
# 5. Legacy protocols / TLS
# =====================================================================================
Write-BT 'Legacy protocols' -Level Head
$sch = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
foreach ($p in 'SSL 2.0','SSL 3.0') {
    Set-BTRegistry "$sch\$p\Server" 'Enabled' 0 -Reason "Disable $p (server)"
    Set-BTRegistry "$sch\$p\Server" 'DisabledByDefault' 1 -Reason "Disable $p by default (server)"
}
if ($DisableLegacyTLS) {
    foreach ($p in 'TLS 1.0','TLS 1.1') {
        Set-BTRegistry "$sch\$p\Server" 'Enabled' 0 -Reason "Disable $p (server) - needs reboot / service restart"
        Set-BTRegistry "$sch\$p\Server" 'DisabledByDefault' 1 -Reason "Disable $p by default (server)"
    }
} elseif (-not $os.Is2025) {
    Add-BTFinding 'TLS' 'TLS 1.0/1.1 may still be enabled (Server 2022 default).' 'Low' 'Use -DisableLegacyTLS if scoring clients support TLS 1.2.'
}
# PowerShell v2 engine lets attackers bypass script-block logging / AMSI
if (Test-BTFeatureInstalled 'PowerShell-V2') {
    [void](Invoke-BTAction -Description 'Remove the PowerShell 2.0 engine (logging/AMSI bypass)' `
        -Action { Uninstall-WindowsFeature -Name PowerShell-V2 -ErrorAction Stop | Out-Null } `
        -Undo @{ Kind='Feature'; Name='PowerShell-V2' })
} else { Write-BT 'OK      PowerShell 2.0 engine not installed' -Level Ok }
Set-BTRegistry 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255 -Reason 'Disable AutoRun on all drives'
Set-BTRegistry 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoAutorun' 1 -Reason 'Disable AutoRun commands'

# =====================================================================================
# 6. Backdoor / persistence cleanup that is always safe
# =====================================================================================
Write-BT 'Accessibility-feature backdoors (sticky keys etc.)' -Level Head
$ifeo = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
$a11y = 'sethc.exe','utilman.exe','osk.exe','Magnify.exe','Narrator.exe','DisplaySwitch.exe','AtBroker.exe'
foreach ($exe in $a11y) {
    Remove-BTRegistryValue "$ifeo\$exe" 'Debugger' -Reason "Remove IFEO debugger hijack on $exe"
}
$shellHashes = @()
foreach ($s in "$env:windir\System32\cmd.exe","$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe","$env:windir\explorer.exe") {
    if (Test-Path $s) { $shellHashes += (Get-FileHash $s -Algorithm SHA256).Hash }
}
foreach ($exe in $a11y) {
    $p = Join-Path "$env:windir\System32" $exe
    if ((Test-Path $p) -and ($shellHashes -contains (Get-FileHash $p -Algorithm SHA256).Hash)) {
        Add-BTFinding 'Backdoor' "$p has been REPLACED with a shell binary." 'Critical' 'Restore it: sfc /scanfile=<path> (or copy from a clean server).'
    }
}
# Any other IFEO debuggers / SilentProcessExit monitors
Get-ChildItem $ifeo -ErrorAction SilentlyContinue | ForEach-Object {
    $d = $_.GetValue('Debugger')
    if ($d -and $a11y -notcontains $_.PSChildName) { Add-BTFinding 'Persistence' "IFEO debugger on $($_.PSChildName): $d" 'High' 'Remove if not expected.' }
}
$wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$ui = (Get-BTRegValue $wl 'Userinit'); $sh = (Get-BTRegValue $wl 'Shell')
if ($ui -and $ui.Value -notmatch '^(?i)C:\\Windows\\system32\\userinit\.exe,?$') { Add-BTFinding 'Persistence' "Winlogon Userinit = $($ui.Value)" 'High' 'Default is C:\Windows\system32\userinit.exe,' }
if ($sh -and $sh.Value -notmatch '^(?i)explorer\.exe$') { Add-BTFinding 'Persistence' "Winlogon Shell = $($sh.Value)" 'High' 'Default is explorer.exe' }
$appinit = Get-BTRegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' 'AppInit_DLLs'
if ($appinit -and "$($appinit.Value)".Trim()) { Add-BTFinding 'Persistence' "AppInit_DLLs = $($appinit.Value)" 'High' 'Clear unless a known product needs it.' }

# Unquoted service paths with spaces (privilege escalation)
Get-CimInstance Win32_Service | Where-Object {
    $_.PathName -and $_.PathName -notmatch '^\s*"' -and ($_.PathName -split '\.exe')[0] -match ' ' -and $_.PathName -notmatch '^(?i)C:\\Windows\\'
} | ForEach-Object { Add-BTFinding 'Services' "Unquoted service path: $($_.Name) -> $($_.PathName)" 'Medium' 'Quote the ImagePath in HKLM\SYSTEM\CurrentControlSet\Services\<name>.' }

# =====================================================================================
# 7. Services
# =====================================================================================
if (-not $SkipServices) {
    Write-BT 'Unneeded / abusable services' -Level Head
    $toDisable = [ordered]@{
        'RemoteRegistry' = 'Remote registry access (lateral movement / recon)'
        'WebClient'      = 'WebDAV client (NTLM relay / coercion)'
        'SSDPSRV'        = 'SSDP discovery (UPnP)'
        'upnphost'       = 'UPnP device host'
        'Fax'            = 'Fax service'
        'TlntSvr'        = 'Telnet server (cleartext)'
        'simptcp'        = 'Simple TCP/IP services (echo/chargen)'
        'SNMPTRAP'       = 'SNMP trap receiver'
        'lltdsvc'        = 'Link-layer topology discovery'
        'MapsBroker'     = 'Downloaded maps manager'
        'lfsvc'          = 'Geolocation'
        'icssvc'         = 'Mobile hotspot'
        'WMPNetworkSvc'  = 'Windows Media Player sharing'
        'XblAuthManager' = 'Xbox Live auth'
        'XblGameSave'    = 'Xbox Live game save'
    }
    # Print Spooler: PrintNightmare. Only disable when this box is NOT acting as a print server.
    $isPrintServer = (Test-BTFeatureInstalled 'Print-Services') -or (Test-BTFeatureInstalled 'Print-Server')
    $shared = @()
    try { $shared = @(Get-Printer -ErrorAction Stop | Where-Object { $_.Shared }) } catch {}
    if (-not $isPrintServer -and $shared.Count -eq 0) {
        $toDisable['Spooler'] = 'Print Spooler (PrintNightmare / printer-bug coercion) - no print role or shared printers found'
    } else {
        Write-BT 'SKIP    Spooler: print role or shared printers present - leaving it running' -Level Skip
    }
    foreach ($name in $toDisable.Keys) {
        if ($ExcludeServices -contains $name) { Write-BT "SKIP    $name (excluded by you)" -Level Skip; continue }
        Set-BTServiceDisabled -Name $name -Reason $toDisable[$name]
    }

    Write-BT 'Scored-service inventory (never modified - review manually)' -Level Head
    foreach ($n in $ProtectedServices) {
        $s = Get-Service $n -ErrorAction SilentlyContinue
        if ($s) { Write-BT ("  {0,-22} {1,-10} {2}" -f $n, $s.Status, $s.StartType) -Level Skip }
    }
    $snmp = Get-Service SNMP -ErrorAction SilentlyContinue
    if ($snmp) {
        $comm = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities' -ErrorAction SilentlyContinue
        if ($comm -and ($comm.PSObject.Properties.Name -contains 'public' -or $comm.PSObject.Properties.Name -contains 'private')) {
            Add-BTFinding 'SNMP' "SNMP uses a default community string (public/private)." 'High' 'Change the community string (coordinate with whoever scores SNMP).'
        }
    }
}

# =====================================================================================
# 8. Firewall (uptime-safe)
# =====================================================================================
if (-not $SkipFirewall) {
    Write-BT 'Windows Firewall' -Level Head
    $profiles = Get-NetFirewallProfile
    $off = @($profiles | Where-Object { -not $_.Enabled })
    if ($off.Count -gt 0) {
        Write-BT ("Profiles OFF: {0}. Creating allow rules for current listeners before enabling." -f (($off.Name) -join ', ')) -Level Warn
        $group = 'BlueTeam Preserve Listeners'
        $seen = @{}
        foreach ($l in $listeners) {
            $key = "$($l.Protocol)-$($l.Port)"
            if ($seen[$key]) { continue }; $seen[$key] = $true
            $ruleName = "BlueTeam-Allow-$key"
            if (Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue) { continue }
            $proto = $l.Protocol; $port = $l.Port; $desc = "Preserve $proto/$port ($($l.Process)) that was listening when the firewall was enabled"
            $sb = [scriptblock]::Create("New-NetFirewallRule -Name '$ruleName' -DisplayName '$ruleName ($($l.Process))' -Group '$group' -Direction Inbound -Action Allow -Protocol $proto -LocalPort $port -Profile Any -Description '$desc' | Out-Null")
            [void](Invoke-BTAction -Description "Allow inbound $proto/$port ($($l.Process))" -Action $sb -Undo @{ Kind='FirewallRule'; Name=$ruleName })
        }
        foreach ($icmp in @(@{N='BlueTeam-Allow-ICMPv4-Echo';P='ICMPv4';T='8'}, @{N='BlueTeam-Allow-ICMPv6-Echo';P='ICMPv6';T='128'})) {
            if (-not (Get-NetFirewallRule -Name $icmp.N -ErrorAction SilentlyContinue)) {
                $sb = [scriptblock]::Create("New-NetFirewallRule -Name '$($icmp.N)' -DisplayName '$($icmp.N)' -Group '$group' -Direction Inbound -Action Allow -Protocol $($icmp.P) -IcmpType $($icmp.T) -Profile Any | Out-Null")
                [void](Invoke-BTAction -Description "Allow inbound ping ($($icmp.P)) - scoring engines often ping" -Action $sb -Undo @{ Kind='FirewallRule'; Name=$icmp.N })
            }
        }
        foreach ($p in $off) {
            $n = $p.Name
            [void](Invoke-BTAction -Description "Enable firewall profile $n" -Action ([scriptblock]::Create("Set-NetFirewallProfile -Name $n -Enabled True")) -Undo @{ Kind='FirewallProfile'; Name=$n; OldEnabled=$false })
        }
    } else { Write-BT 'OK      All firewall profiles enabled (existing rules left as-is)' -Level Ok }

    foreach ($p in $profiles) {
        if (-not $p.LogBlocked -or -not $p.LogAllowed -or $p.LogMaxSizeKilobytes -lt 32767) {
            $n = $p.Name
            [void](Invoke-BTAction -Description "Firewall logging on for $n (allowed+blocked, 32MB)" `
                -Action ([scriptblock]::Create("Set-NetFirewallProfile -Name $n -LogBlocked True -LogAllowed True -LogMaxSizeKilobytes 32767 -LogFileName '%systemroot%\system32\LogFiles\Firewall\pfirewall.log'")) `
                -Undo @{ Kind='FirewallLog'; Name=$n; LogBlocked="$($p.LogBlocked)"; LogAllowed="$($p.LogAllowed)"; LogMaxSizeKilobytes=$p.LogMaxSizeKilobytes; LogFileName=$p.LogFileName })
        } else { Write-BT "OK      Firewall logging configured for $($p.Name)" -Level Ok }
        if ($p.DefaultInboundAction -eq 'Allow') {
            Add-BTFinding 'Firewall' "Profile $($p.Name) default inbound action is ALLOW." 'High' 'Add allow rules for scored ports, then: Set-NetFirewallProfile -Name <p> -DefaultInboundAction Block'
        }
    }

    if (-not $NoBackdoorPortBlocks) {
        # Classic bind-shell / remote-control ports. Only blocked when NOTHING is listening on them.
        $bad = @(
            @{P='TCP';Port=23;W='Telnet'}, @{P='UDP';Port=69;W='TFTP'}, @{P='TCP';Port='512-514';W='rexec/rlogin/rsh'},
            @{P='TCP';Port=1337;W='common backdoor'}, @{P='TCP';Port=4444;W='Metasploit default'}, @{P='TCP';Port=4899;W='Radmin'},
            @{P='TCP';Port='5800-5801';W='VNC http'}, @{P='TCP';Port='5900-5902';W='VNC'}, @{P='TCP';Port='6666-6669';W='IRC'},
            @{P='TCP';Port=12345;W='NetBus'}, @{P='TCP';Port=31337;W='Back Orifice'}
        )
        foreach ($b in $bad) {
            $range = "$($b.Port)" -split '-'
            $lo = [int]$range[0]; $hi = if ($range.Count -gt 1) { [int]$range[1] } else { $lo }
            $inUse = $listeners | Where-Object { $_.Protocol -eq $b.P -and $_.Port -ge $lo -and $_.Port -le $hi }
            $ruleName = "BlueTeam-Block-$($b.P)-$($b.Port)"
            if ($inUse) {
                Add-BTFinding 'Ports' "Something is LISTENING on $($b.P)/$($b.Port) ($($b.W)): $(($inUse.Process | Select-Object -Unique) -join ', ')" 'High' 'Investigate - left open in case it is scored.'
                continue
            }
            if (Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue) { continue }
            $sb = [scriptblock]::Create("New-NetFirewallRule -Name '$ruleName' -DisplayName '$ruleName ($($b.W))' -Group 'BlueTeam Backdoor Blocks' -Direction Inbound -Action Block -Protocol $($b.P) -LocalPort $($b.Port) -Profile Any | Out-Null")
            [void](Invoke-BTAction -Description "Block inbound $($b.P)/$($b.Port) ($($b.W)) - nothing listening" -Action $sb -Undo @{ Kind='FirewallRule'; Name=$ruleName })
        }
    }

    # Report high-risk listeners exposed to the network
    $risky = @{ 21='FTP'; 23='Telnet'; 135='RPC'; 139='NetBIOS'; 445='SMB'; 1433='MSSQL'; 3306='MySQL'; 3389='RDP'; 5432='PostgreSQL'; 5985='WinRM'; 5986='WinRM-HTTPS'; 161='SNMP' }
    foreach ($l in $listeners) {
        if ($l.Process -match '^(?i)(nc|nc64|ncat|netcat|socat|powershell|pwsh|cmd|python\d*|perl|ruby|rundll32|regsvr32|mshta|wscript|cscript)$') {
            Add-BTFinding 'Ports' "$($l.Process) (PID $($l.PID)) is listening on $($l.Protocol)/$($l.Port)" 'Critical' 'Likely a bind shell. Investigate and kill if it is not yours.'
        } elseif ($risky.ContainsKey($l.Port)) {
            Write-BT ("  exposed: {0}/{1} {2} ({3}) - make sure it is scored or needed" -f $l.Protocol, $l.Port, $risky[$l.Port], $l.Process) -Level Skip
        }
    }
}

# 9. Microsoft Defender (no blocking: ASR rules in AUDIT mode) - see lib\BlueTeam.Defender.ps1
. (Join-Path $PSScriptRoot '..\lib\BlueTeam.Defender.ps1')
Stop-BTSession
