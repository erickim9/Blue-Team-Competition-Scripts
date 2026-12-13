# Blue Team Competition Scripts

PowerShell scripts I use for blue team comps (CCDC-style) on Windows Server 2022 and 2025.
The main goal is to lock things down without taking scored services offline, and to get
alerts when the red team starts dropping scheduled tasks, services, new admins, etc.

Everything runs on the built-in Windows PowerShell 5.1 and needs an admin prompt. Nothing
gets downloaded.

## Quick start

Copy the repo onto the server, open PowerShell as admin:

```powershell
Set-ExecutionPolicy -Scope Process Bypass -Force
cd C:\path\to\Blue-Team-Competition-Scripts

# check syntax + make sure Defender won't block anything (changes nothing)
.\tools\Test-BlueTeamToolkit.ps1

# dry run - shows what would change
.\Start-BlueTeam.ps1

# do it for real, sending alerts to the box you're watching from
.\Start-BlueTeam.ps1 -Apply -SyslogServer 10.0.0.50
```

On the box you're watching alerts from:

```powershell
.\scripts\BlueTeam-Collector.ps1 -OpenFirewall -AllowedSources 10.0.0.0/24
```

If something scored goes down afterwards:

```powershell
.\scripts\Restore-BlueTeam.ps1
```

## What's in here

- `Start-BlueTeam.ps1` - runs hardening, logging and installs the monitor
- `scripts/Invoke-BlueTeamHardening.ps1` - hardening
- `scripts/Enable-BlueTeamLogging.ps1` - audit policy, PowerShell logging, Sysmon, WEF
- `scripts/BlueTeam-Monitor.ps1` - detection, runs as a scheduled task every 2 min
- `scripts/BlueTeam-Collector.ps1` - central console for alerts from all boxes
- `scripts/Restore-BlueTeam.ps1` - undo
- `lib/` - shared helpers, and the Defender part of the hardening
- `config/detections.json` - command line detection regexes (base64'd, see below)
- `config/sysmon-blueteam.xml` - small Sysmon config
- `tools/Test-BlueTeamToolkit.ps1` - pre-flight check

Output goes to `C:\BlueTeam\` (only SYSTEM and admins can read it): backups and
`changes.json` for each run, alerts, the monitor's snapshot, PowerShell transcripts,
and the collector's logs. Set `$env:BLUETEAM_ROOT` to put it somewhere else.

## Hardening

Without `-Apply` it only prints what it would do. With `-Apply` every change is recorded
so `Restore-BlueTeam.ps1` can put it back.

What it changes by default:

- SMBv1 off, SMB signing enabled (not required), no null sessions or guest SMB logons
- LLMNR off
- WDigest off, no LM hashes, no anonymous SAM/share enumeration, NTLMv2 only, Guest
  disabled, cached logons capped at 4
- RDP stays on but requires NLA and TLS
- SSL 2.0/3.0 off, PowerShell 2.0 engine removed (it skips logging), AutoRun off, UAC
  turned back on if someone disabled it
- removes IFEO debugger hijacks on sethc/utilman/osk/etc. (sticky keys backdoor)
- disables RemoteRegistry, WebClient, SSDP, UPnP, Fax, Telnet, Simple TCP, SNMPTRAP and
  a few consumer services. Print Spooler only gets disabled if the box isn't a print
  server.
- Defender: removes "disable Defender" policy keys, turns protections back on, adds ASR
  rules in audit mode only (they log, they don't block)

It never touches IIS, DNS, AD, SQL, file shares, RDP, WinRM, FTP, SSH, DHCP or SMTP. Use
`-ExcludeServices` for anything else you need to keep.

### Firewall

This is the part most likely to kill uptime, so it's careful:

1. The current policy gets exported first (`firewall-policy.wfw` in the backup folder).
2. If a profile is off, it adds allow rules for every port that's listening right now,
   plus ping, and only then turns the profile on.
3. If the firewall is already on, existing rules are left alone.
4. Logging gets turned on for allowed and dropped traffic.
5. Common backdoor ports (23, 4444, 1337, 5900, 31337, etc.) get block rules, but only if
   nothing is listening on them. If something is, it tells you instead.

### Optional switches

These can break old clients or need a reboot, so they're off by default:

- `-RequireSmbSigning`
- `-StrictNTLM` - refuse LM/NTLMv1
- `-DisableLegacyTLS` - TLS 1.0/1.1 off (already off on 2025)
- `-DisableNetBIOS`
- `-EnableLsaProtection` - RunAsPPL, needs a reboot
- `-RemoveDefenderExclusions` - by default exclusions are only reported

There's also `-SkipFirewall`, `-SkipServices`, `-SkipDefender` and `-NoBackdoorPortBlocks`.

Some things are only reported, never changed: unquoted service paths, replaced sticky
keys binaries, weird Winlogon Userinit/Shell values, AppInit_DLLs, other IFEO debuggers,
`LocalAccountTokenFilterPolicy=1`, default SNMP communities, shells listening on ports.

## Logging

`Enable-BlueTeamLogging.ps1 -Apply` turns on:

- advanced audit policy for logons, process creation (with command line), scheduled
  tasks (4698-4702), service installs, account/group changes, policy changes and
  firewall rule changes. Kerberos and DS changes too on DCs. Set by GUID so it works on
  non-English installs, and it only turns things on.
- PowerShell script block, module and transcription logging (transcripts go to
  `C:\BlueTeam\transcripts`)
- bigger logs (Security 1 GB), and the Task Scheduler operational log, which is off by
  default
- a `BlueTeam` event log for alerts
- Sysmon if you pass `-SysmonPath` - copy Sysmon64.exe over yourself, it has to be signed
  by Microsoft

## Getting logs to one place

Two ways, you can use both.

Syslog (works on workgroups): every monitor sends its alerts plus a heartbeat to a
syslog server.

```powershell
# each server
.\scripts\BlueTeam-Monitor.ps1 -Install -SyslogServer 10.0.0.50

# the box you watch from
.\scripts\BlueTeam-Collector.ps1 -OpenFirewall -AllowedSources 10.0.0.0/24
.\scripts\BlueTeam-Collector.ps1 -Summary
```

The collector color codes alerts and beeps on critical ones. If a host goes quiet for 6
minutes it prints `HOST SILENT`, which usually means someone killed the monitor or the
box is down. You can also point `-SyslogServer` at Splunk/Graylog/Wazuh, the message body
is JSON.

Windows Event Forwarding (domain only, since it uses Kerberos):

```powershell
# log server
.\scripts\Enable-BlueTeamLogging.ps1 -Apply -WefRole Collector
# everything else
.\scripts\Enable-BlueTeamLogging.ps1 -Apply -WefRole Forwarder -CollectorFqdn logs01.corp.local
# check it
wecutil gr BlueTeam-Forwarded
.\scripts\BlueTeam-Collector.ps1 -ShowForwarded
```

Forwarded events end up in Event Viewer under Forwarded Events. The forwarder setup
restarts WinRM once.

## Monitor

```powershell
.\scripts\BlueTeam-Monitor.ps1 -Hunt        # one-off sweep for existing persistence
.\scripts\BlueTeam-Monitor.ps1 -Watch       # live in the console
.\scripts\BlueTeam-Monitor.ps1 -Install     # scheduled task, every 2 min as SYSTEM
.\scripts\BlueTeam-Monitor.ps1 -Uninstall
Get-Content C:\BlueTeam\alerts\alerts.log -Wait -Tail 30
```

The first run saves a baseline and does a hunt. After that it alerts once per change. It
never kills, deletes or blocks anything, so a false positive can't take a service down.

Scheduled tasks get the most attention since that's where red team usually hides stuff:

- 4698/4699/4702 and Task Scheduler 106/140/141 tell you who made or changed what
- the snapshot diff catches new tasks and changed actions, users, triggers or hidden
  flags
- tasks hidden by deleting their `SD` registry value (they don't show in schtasks) get
  flagged
- new or changed tasks get scored: exe in a user-writable folder, LOLBins (mshta,
  rundll32, certutil, ...), URLs, encoded/IEX PowerShell, SYSTEM tasks running from odd
  paths, tasks repeating every few minutes, non-Microsoft binaries hiding under
  `\Microsoft\`

It also alerts on log clearing, new admins, new users, new services or changed service
paths, Run keys/Winlogon/IFEO changes, WMI persistence, Defender being turned off or
getting exclusions, firewall changes, brute force, RDP logons, LSASS dumping and download
cradles, web servers spawning shells, new listening ports, and scored services stopping
or their ports going away.

## Notes

- Defender doesn't love these scripts. Detection code has a lot of the same keywords as
  attack tools, so the command line regexes are stored base64'd in
  `config/detections.json` and the Defender hardening lives in its own file. Run
  `tools\Test-BlueTeamToolkit.ps1` on each box first. If it says something's blocked,
  add a Defender exclusion for the folder.
- Try it in a lab before a comp, environments differ.
- The syslog traffic is unauthenticated UDP, so use `-AllowedSources` on the collector.
- LSA protection, TLS and UAC changes need a reboot.
- Restore leaves `C:\BlueTeam` and the `BlueTeam` event log in place.

## License

MIT. Only use this on systems you're allowed to manage.
