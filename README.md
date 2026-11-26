# BlueTeam Windows Server Toolkit

Uptime-safe hardening, logging and threat monitoring for **Windows Server 2022 and 2025**, built for blue team competitions (CCDC-style) where scored services have to stay up.

- **Hardening that doesn't break scoring.** Audit mode is the default. Every change is logged and can be undone. Scored services (IIS, DNS, AD, SQL, SMB shares, RDP, WinRM, FTP, SSH and others) are never stopped.
- **Full telemetry.** Advanced audit policy, process command lines, PowerShell logging, Task Scheduler logging, larger logs and optional Sysmon.
- **Detection.** A monitor runs every 2 minutes. It reads new events and compares the system against its last snapshot: scheduled tasks (including *hidden* ones), services, listening ports, admins, autoruns, WMI persistence, Defender tampering, firewall changes and sticky-keys backdoors.
- **Centralized logging.** Alerts and heartbeats go over syslog to a central collector console, Splunk, Graylog or Wazuh. This works in workgroups too. In a domain you can also set up Windows Event Forwarding (WEF) for the raw events.

> Requires PowerShell 5.1 (built in) and an elevated prompt. No internet access is needed and nothing is downloaded.

---

## Quick start

```powershell
# 1. Copy the repo to the server, then in an elevated PowerShell:
Set-ExecutionPolicy -Scope Process Bypass -Force
cd C:\path\to\blueteam-toolkit

# 2. Pre-flight: syntax + antivirus check (changes nothing)
.\tools\Test-BlueTeamToolkit.ps1

# 3. AUDIT first - shows what would change, changes nothing
.\Start-BlueTeam.ps1

# 4. Apply, sending alerts to your collector box
.\Start-BlueTeam.ps1 -Apply -SyslogServer 10.0.0.50

# 5. On the collector box (any Windows machine the team watches)
.\scripts\BlueTeam-Collector.ps1 -OpenFirewall -AllowedSources 10.0.0.0/24
```

If something scored breaks:

```powershell
.\scripts\Restore-BlueTeam.ps1            # undo the last -Apply session
```

---

## Repository layout

| Path | Purpose |
|---|---|
| `Start-BlueTeam.ps1` | One-shot wrapper: harden, then logging, then install the monitor |
| `scripts/Invoke-BlueTeamHardening.ps1` | Port, protocol and service hardening (audit by default) |
| `scripts/Enable-BlueTeamLogging.ps1` | Audit policy, PowerShell logging, log sizes, Sysmon, WEF |
| `scripts/BlueTeam-Monitor.ps1` | Detection engine (scheduled task, live watch, or one-off hunt) |
| `scripts/BlueTeam-Collector.ps1` | Central syslog receiver, host-silence alarm, summaries, WEF viewer |
| `scripts/Restore-BlueTeam.ps1` | Undo any applied session |
| `lib/BlueTeam.Common.ps1` | Shared helpers that record every change |
| `lib/BlueTeam.Defender.ps1` | Defender part of the hardening (a separate file so AV scans it on its own) |
| `config/detections.json` | Command-line detection regexes (base64, so AV doesn't flag the monitor) |
| `config/sysmon-blueteam.xml` | Compact Sysmon config focused on competition threats |
| `tools/Test-BlueTeamToolkit.ps1` | Pre-flight check: syntax plus an AMSI/Defender scan of every script. Changes nothing |

Everything the toolkit writes goes under `C:\BlueTeam\` (ACL: SYSTEM + Administrators only):

```
C:\BlueTeam\
  backups\<time>-harden-apply\   changes.json, findings.json, firewall-policy.wfw, services.csv, listening-ports.csv
  alerts\alerts.log              human-readable alerts from this host
  alerts\alerts.jsonl            same, JSON lines
  state\                         monitor snapshot / baseline
  transcripts\                   PowerShell transcripts (all users)
  central\                       collector output (all hosts)
  bin\                           copy of the monitor used by the scheduled task
```

Set `$env:BLUETEAM_ROOT` to use a different folder.

---

## What the hardening does

### Applied by default with `-Apply` (safe for uptime)

| Area | Change |
|---|---|
| SMB | SMBv1 off, signing *enabled* (negotiated), null-session restrictions, no insecure guest auth |
| Poisoning | LLMNR off |
| Credentials | WDigest off, no LM hashes, no anonymous SAM/share enumeration, NTLMv2 only (level 3), Guest disabled, cached logons capped at 4 |
| RDP | Stays **on**, with NLA, TLS and high encryption |
| Legacy | SSL 2.0/3.0 off, PowerShell 2.0 engine removed (it bypasses logging), AutoRun off, UAC re-enabled if it was off |
| Backdoors | Removes IFEO `Debugger` hijacks on sethc, utilman, osk, Magnify, Narrator, DisplaySwitch and AtBroker |
| Services | Disables RemoteRegistry, WebClient, SSDP, UPnP, Fax, Telnet, Simple TCP, SNMPTRAP, LLTD and consumer services. Print Spooler is disabled **only if** there is no print role and no shared printer |
| Firewall | See below |
| Defender | Removes "disable Defender" policy keys, turns real-time, behavior and script scanning back on, enables PUA and 9 ASR rules in **AUDIT** mode (they log but never block) |

### Firewall logic (the uptime-safe part)

1. The current policy is exported to `firewall-policy.wfw` first.
2. If a profile is **off**, an allow rule is created for **every port listening right now**, plus ping, *before* the profile is turned on. Anything scored that was reachable stays reachable.
3. If profiles are already on, existing rules and default actions are left alone. A default-allow inbound profile is reported as a finding.
4. Logging is turned on for both allowed and dropped traffic (32 MB, `pfirewall.log`).
5. Inbound block rules are added for classic backdoor ports (23, 69/udp, 512-514, 1337, 4444, 4899, 5800-5902, 6666-6669, 12345, 31337), **but only for ports where nothing is listening**. If something is listening on one of them, it is reported instead.

### Opt-in switches (can affect old clients or need a reboot)

| Switch | Effect |
|---|---|
| `-RequireSmbSigning` | Require SMB signing (blocks NTLM relay) |
| `-StrictNTLM` | LmCompatibilityLevel 5 (refuse LM/NTLMv1) |
| `-DisableLegacyTLS` | TLS 1.0/1.1 off server-side (already off by default on 2025) |
| `-DisableNetBIOS` | NetBIOS over TCP/IP off and P-node mode |
| `-EnableLsaProtection` | LSASS as a protected process (blocks mimikatz). **Reboot required** |
| `-RemoveDefenderExclusions` | Delete all Defender exclusions (by default they are only reported) |
| `-ExcludeServices Spooler,...` | Never touch these services |
| `-SkipFirewall` / `-SkipServices` / `-SkipDefender` / `-NoBackdoorPortBlocks` | Skip whole sections |

### Report-only findings

These are never changed automatically: unquoted service paths, replaced accessibility binaries, non-default Winlogon Userinit/Shell, AppInit_DLLs, other IFEO debuggers, `LocalAccountTokenFilterPolicy=1`, default SNMP communities, shells listening on ports, exposed risky ports, Defender exclusions and LSA protection status.

---

## Logging

`Enable-BlueTeamLogging.ps1 -Apply` sets up the following:

- **Advanced audit policy** (set by GUID so it works in any OS language, and only ever adds). It covers logon/logoff, process creation, scheduled-task object access (4698-4702), security system extension (4697), user/group/computer account management, audit and authentication policy changes, firewall rule changes (4946-4948), sensitive privilege use and file shares. Domain controllers also get Kerberos and DS changes.
- **Command line in 4688** events.
- **PowerShell** script block (4104), module (4103) and transcription logging to `C:\BlueTeam\transcripts`.
- **Channels enabled or enlarged:** Security 1 GB, PowerShell Operational 512 MB, TaskScheduler Operational (off by default in Windows), Defender, WMI-Activity, RDP, Firewall, BITS, WinRM, SMBServer, CodeIntegrity, Sysmon.
- A **`BlueTeam` event log** that holds the monitor's alerts.
- **Sysmon (optional).** Copy `Sysmon64.exe` from Sysinternals to the server yourself, then use `-SysmonPath D:\Sysmon64.exe`. The binary must have a valid Microsoft signature. Running it this way accepts the Sysinternals EULA.

---

## Centralized logging

There are two complementary paths.

### A) Syslog alerts: works everywhere, including workgroups

Every monitor sends its **alerts and a heartbeat every pass** to a syslog server over UDP:

```powershell
# On each server
.\scripts\BlueTeam-Monitor.ps1 -Install -SyslogServer 10.0.0.50 [-SyslogPort 514]

# On the collector
.\scripts\BlueTeam-Collector.ps1 -OpenFirewall -AllowedSources 10.0.0.0/24
.\scripts\BlueTeam-Collector.ps1 -Summary         # counts per host, top rules, latest critical alerts
```

The collector shows a live, color-coded feed and beeps on Critical alerts. It saves `central\all.jsonl` and `central\<host>.log`. **If a host stops sending heartbeats for 6 minutes it raises `HOST SILENT`.** That catches a red team killing the monitor or a box going down. You can point `-SyslogServer` at Splunk, Graylog, Wazuh or rsyslog instead, since the payload is JSON inside an RFC 5424 message.

### B) Windows Event Forwarding: raw events, domain only

```powershell
# Log server
.\scripts\Enable-BlueTeamLogging.ps1 -Apply -WefRole Collector
# Every other server
.\scripts\Enable-BlueTeamLogging.ps1 -Apply -WefRole Forwarder -CollectorFqdn logs01.corp.local
# Check / view on the collector
wecutil gr BlueTeam-Forwarded
.\scripts\BlueTeam-Collector.ps1 -ShowForwarded
```

The collector creates a source-initiated subscription that accepts all Domain Computers and Domain Controllers. It forwards high-value Security, System, PowerShell, TaskScheduler, Defender, WMI and RDP events, all Sysmon events and the `BlueTeam` alert log into **Forwarded Events**. Setting up a forwarder restarts WinRM once, which takes a couple of seconds.

---

## Monitor

```powershell
.\scripts\BlueTeam-Monitor.ps1 -Hunt        # one-off sweep of existing persistence
.\scripts\BlueTeam-Monitor.ps1 -Watch       # live console every 30 s
.\scripts\BlueTeam-Monitor.ps1 -Install     # scheduled task 'BlueTeam-Monitor' (SYSTEM, every 2 min + at boot)
.\scripts\BlueTeam-Monitor.ps1 -Uninstall
Get-Content C:\BlueTeam\alerts\alerts.log -Wait -Tail 30    # follow alerts locally
```

The first run records a **baseline** and hunts for persistence that is already there. Every later run alerts once on each change.

### Scheduled-task detection

- Events 4698, 4699 and 4702 (Security) and 106, 140 and 141 (TaskScheduler) show *who* created, changed or deleted *what*, including the full action command.
- Snapshot diffs catch new tasks, changed actions or principals, and changed triggers, repetition or hidden settings.
- **Hidden tasks.** A task whose registry `SD` value was deleted is invisible to `schtasks` but is caught here.
- **Risk scoring** for new or changed tasks looks for actions in user-writable paths, LOLBins (mshta, regsvr32, rundll32, certutil, bitsadmin and others), URLs, encoded or IEX PowerShell, non-Microsoft tasks running as SYSTEM from odd paths, repetition every 5 minutes or less, and non-Windows binaries hiding under `\Microsoft\`.

### Other detections (sample)

| Severity | Examples |
|---|---|
| Critical | Log cleared (1102/104), member added to Administrators or Domain Admins, Defender disabled or exclusion added, WMI permanent subscription, firewall profile turned off, service binary path changed, LSASS dump or mimikatz command lines, download cradles, web server spawning a shell (web shell), sticky-keys backdoor, shell process listening on a port, hidden scheduled task |
| High | New user, new service (7045/4697), new scheduled task, new autorun (Run keys, Winlogon, IFEO, SilentProcessExit, LSA packages, Startup folder), brute force (at least 10 failures from one IP), logon type 9 (pass-the-hash style), CreateRemoteThread (Sysmon) |
| Medium | RDP logons, firewall rule changes, **scored-service warnings**: an automatic service stopped, a service crashed (7034), or a listening port disappeared |

The monitor **never blocks, kills or deletes anything**. It only reports, so a false positive can't take a service down.

---

## Competition playbook

1. **First 5 minutes:** run `.\Start-BlueTeam.ps1` (audit) on each box and read the findings. Change passwords.
2. Run `.\Start-BlueTeam.ps1 -Apply -SyslogServer <collector>` on each box. Use `-ExcludeServices` for anything the scoring needs (for example `Spooler` on a print server).
3. Start `BlueTeam-Collector.ps1` on the watch station and keep it visible.
4. Check the scoring dashboard. If anything went down, run `Restore-BlueTeam.ps1 -Only Service` or `-Only FirewallRule`, or restore everything.
5. Once services are confirmed, consider the opt-in switches and tighten firewall default actions per scored port.

---

## Notes and limitations

- **Antivirus.** Detection tools contain the same keywords as attack tools, so Defender's AMSI can mistake them for malware. The toolkit is split up and encodes its detection patterns so that every script passes a Defender AMSI scan. Signatures change, though, so run `tools\Test-BlueTeamToolkit.ps1` on each server first. It only scans and runs nothing. If a file is reported as blocked, add a Defender exclusion for the toolkit folder on that box.
- Checked under Windows PowerShell 5.1 for syntax and for AMSI scanning. The monitor's snapshot/diff and detection logic was also exercised read-only. **Run it in audit mode and try it in a lab before a competition.** Every environment is different.
- WEF over HTTP relies on Kerberos, so it needs a domain. In workgroups use the syslog path.
- The syslog transport is unauthenticated UDP. Restrict the collector with `-AllowedSources`.
- `-EnableLsaProtection`, TLS changes and UAC changes take effect after a reboot.
- Restore puts settings back but keeps the `BlueTeam` event log and `C:\BlueTeam`.

## License

MIT. See [LICENSE](LICENSE). Use only on systems you are authorized to administer.
