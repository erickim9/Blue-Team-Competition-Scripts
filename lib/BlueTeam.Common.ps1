#Requires -Version 5.1
<#
    BlueTeam.Common.ps1 - shared helpers for the BlueTeam toolkit.
    Dot-source this file; do not run it directly.

    Every change made by the toolkit goes through a "tracked" helper so that it is
    recorded in <backup dir>\changes.json and can be reverted with Restore-BlueTeam.ps1.
    When $script:BTApply is $false (the default) helpers only REPORT what they would do.
#>

Set-StrictMode -Version 2.0

if (-not $env:BLUETEAM_ROOT) { $env:BLUETEAM_ROOT = 'C:\BlueTeam' }
$script:BTRoot      = $env:BLUETEAM_ROOT
$script:BTApply     = $false
$script:BTChanges   = New-Object System.Collections.ArrayList
$script:BTFindings  = New-Object System.Collections.ArrayList
$script:BTSession   = $null
$script:BTLogFile   = $null

function Assert-BTAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'This script must be run from an elevated (Run as Administrator) PowerShell session.'
    }
}

function Initialize-BTDirectories {
    foreach ($d in 'backups','reports','alerts','state','transcripts','logs','central') {
        $p = Join-Path $script:BTRoot $d
        if (-not (Test-Path $p)) { New-Item -ItemType Directory -Path $p -Force | Out-Null }
    }
    # Lock the root down to SYSTEM + Administrators (attackers with user rights should not
    # be able to read state/alerts or tamper with them). Transcripts must stay writable by
    # users, so that folder gets an extra write-only ACE. Done once (marker file).
    $marker = Join-Path $script:BTRoot 'state\.acl-set'
    if (Test-Path $marker) { return }
    try {
        $acl = New-Object System.Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true, $false)
        $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
        $none    = [System.Security.AccessControl.PropagationFlags]::None
        foreach ($sid in 'S-1-5-18','S-1-5-32-544') {
            $acct = New-Object System.Security.Principal.SecurityIdentifier($sid)
            $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($acct,'FullControl',$inherit,$none,'Allow')))
        }
        Set-Acl -Path $script:BTRoot -AclObject $acl -ErrorAction Stop

        $t = Join-Path $script:BTRoot 'transcripts'
        $tacl = Get-Acl $t
        $users = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')
        $rights = [System.Security.AccessControl.FileSystemRights]'CreateFiles,AppendData,CreateDirectories,WriteAttributes,WriteExtendedAttributes,ReadAttributes,Synchronize'
        $tacl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($users,$rights,$inherit,$none,'Allow')))
        Set-Acl -Path $t -AclObject $tacl -ErrorAction Stop
        Set-Content -Path $marker -Value (Get-Date -Format s)
    } catch {
        Write-BT "Could not set ACLs on $($script:BTRoot): $($_.Exception.Message)" -Level Warn
    }
}

function Write-BT {
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('Info','Ok','Warn','Error','Change','Skip','Find','Head')][string]$Level = 'Info'
    )
    $color = @{ Info='Gray'; Ok='Green'; Warn='Yellow'; Error='Red'; Change='Cyan'; Skip='DarkGray'; Find='Magenta'; Head='White' }[$Level]
    $tag   = @{ Info='[*]'; Ok='[+]'; Warn='[!]'; Error='[x]'; Change='[~]'; Skip='[-]'; Find='[?]'; Head='===' }[$Level]
    $line  = "$tag $Message"
    if ($Level -eq 'Head') { $line = "`n=== $Message ===" }
    Write-Host $line -ForegroundColor $color
    if ($script:BTLogFile) {
        try { Add-Content -Path $script:BTLogFile -Value ("{0} {1}" -f (Get-Date -Format s), $line) -Encoding UTF8 } catch {}
    }
}

function Start-BTSession {
    param([Parameter(Mandatory)][string]$Name, [switch]$Apply)
    $script:BTApply = [bool]$Apply
    $ts = Get-Date -Format 'yyyyMMdd-HHmmss'
    $mode = if ($Apply) { 'apply' } else { 'audit' }
    $dir = Join-Path (Join-Path $script:BTRoot 'backups') "$ts-$Name-$mode"
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $script:BTSession = $dir
    $script:BTLogFile = Join-Path $dir 'session.log'
    $script:BTChanges.Clear()
    $script:BTFindings.Clear()
    $os = Get-BTOSInfo
    Write-BT "$Name ($mode mode) on $($env:COMPUTERNAME) - $($os.Caption) build $($os.Build)$(if($os.IsDC){' [Domain Controller]'})" -Level Head
    if (-not $Apply) { Write-BT 'AUDIT MODE: nothing will be changed. Re-run with -Apply to make changes.' -Level Warn }
    return $dir
}

function Stop-BTSession {
    if (-not $script:BTSession) { return }
    $changesFile  = Join-Path $script:BTSession 'changes.json'
    $findingsFile = Join-Path $script:BTSession 'findings.json'
    # Always write arrays (PS 5.1 unwraps single-item arrays otherwise)
    ConvertTo-Json -InputObject @($script:BTChanges) -Depth 6 | Set-Content -Path $changesFile -Encoding UTF8
    ConvertTo-Json -InputObject @($script:BTFindings) -Depth 6 | Set-Content -Path $findingsFile -Encoding UTF8
    $verb = if ($script:BTApply) { 'applied' } else { 'would be applied' }
    Write-BT ("{0} change(s) {1}; {2} finding(s) need review." -f $script:BTChanges.Count, $verb, $script:BTFindings.Count) -Level Head
    Write-BT "Session folder: $($script:BTSession)" -Level Info
    if ($script:BTApply -and $script:BTChanges.Count -gt 0) {
        Write-BT "Undo with: .\scripts\Restore-BlueTeam.ps1 -BackupPath '$($script:BTSession)'" -Level Info
    }
}

function Get-BTOSInfo {
    $os = Get-CimInstance Win32_OperatingSystem
    [pscustomobject]@{
        Caption     = $os.Caption
        Build       = [int]$os.BuildNumber
        ProductType = [int]$os.ProductType      # 1=workstation 2=DC 3=server
        IsDC        = ([int]$os.ProductType -eq 2)
        IsServer    = ([int]$os.ProductType -ne 1)
        Is2025      = ([int]$os.BuildNumber -ge 26100)
    }
}

function Add-BTFinding {
    param([string]$Category, [string]$Message, [ValidateSet('Low','Medium','High','Critical')][string]$Severity = 'Medium', [string]$Recommendation = '')
    [void]$script:BTFindings.Add([pscustomobject]@{ Category=$Category; Severity=$Severity; Message=$Message; Recommendation=$Recommendation })
    Write-BT "[$Severity] $Category - $Message" -Level Find
    if ($Recommendation) { Write-BT "      -> $Recommendation" -Level Skip }
}

function Add-BTChange {
    param([Parameter(Mandatory)][hashtable]$Record)
    $Record['Time'] = (Get-Date -Format s)
    $Record['Applied'] = $script:BTApply
    [void]$script:BTChanges.Add([pscustomobject]$Record)
}

# ---------------------------------------------------------------- registry
function Get-BTRegValue {
    param([string]$Path, [string]$Name)
    if (-not (Test-Path $Path)) { return $null }
    $key = Get-Item -Path $Path
    if ($key.GetValueNames() -notcontains $Name) { return $null }
    [pscustomobject]@{
        Value = $key.GetValue($Name, $null, 'DoNotExpandEnvironmentNames')
        Type  = $key.GetValueKind($Name).ToString()
    }
}

function Set-BTRegistry {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)]$Value,
        [ValidateSet('DWord','QWord','String','ExpandString','MultiString','Binary')][string]$Type = 'DWord',
        [Parameter(Mandatory)][string]$Reason
    )
    $old = Get-BTRegValue -Path $Path -Name $Name
    if ($old -and ("$($old.Value)" -eq "$Value")) {
        Write-BT "OK      $Reason" -Level Ok
        return
    }
    $oldText = if ($old) { "$($old.Value)" } else { '<not set>' }
    Write-BT "CHANGE  $Reason  [$Path\$Name : $oldText -> $Value]" -Level Change
    if ($script:BTApply) {
        try {
            if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
            New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force -ErrorAction Stop | Out-Null
        } catch {
            Write-BT "Failed to set $Path\$Name : $($_.Exception.Message)" -Level Error
            return
        }
    }
    $oldVal = $null; $oldType = $null
    if ($old) { $oldVal = $old.Value; $oldType = $old.Type }
    if ($oldVal -is [byte[]]) { $oldVal = [int[]]$oldVal }
    Add-BTChange @{ Kind='Registry'; Path=$Path; Name=$Name; NewValue=$Value; NewType=$Type; OldExists=[bool]$old; OldValue=$oldVal; OldType=$oldType; Reason=$Reason }
}

function Remove-BTRegistryValue {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Reason)
    $old = Get-BTRegValue -Path $Path -Name $Name
    if (-not $old) { return }
    Write-BT "REMOVE  $Reason  [$Path\$Name = $($old.Value)]" -Level Change
    if ($script:BTApply) {
        try { Remove-ItemProperty -Path $Path -Name $Name -Force -ErrorAction Stop }
        catch { Write-BT "Failed to remove $Path\$Name : $($_.Exception.Message)" -Level Error; return }
    }
    $oldVal = $old.Value
    if ($oldVal -is [byte[]]) { $oldVal = [int[]]$oldVal }
    Add-BTChange @{ Kind='RegistryRemove'; Path=$Path; Name=$Name; OldValue=$oldVal; OldType=$old.Type; Reason=$Reason }
}

# ---------------------------------------------------------------- services
function Set-BTServiceDisabled {
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Reason)
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $svc) { Write-BT "N/A     $Name not installed ($Reason)" -Level Skip; return }
    if ($svc.StartType -eq 'Disabled' -and $svc.Status -eq 'Stopped') { Write-BT "OK      $Name already disabled" -Level Ok; return }
    Write-BT "CHANGE  Disable service $Name ($($svc.DisplayName)) - $Reason  [was $($svc.StartType)/$($svc.Status)]" -Level Change
    $oldStart = "$($svc.StartType)"; $oldStatus = "$($svc.Status)"
    if ($script:BTApply) {
        try {
            if ($svc.Status -ne 'Stopped') { Stop-Service -Name $Name -Force -ErrorAction Stop }
            Set-Service -Name $Name -StartupType Disabled -ErrorAction Stop
        } catch { Write-BT "Failed to disable $Name : $($_.Exception.Message)" -Level Error; return }
    }
    Add-BTChange @{ Kind='Service'; Name=$Name; OldStartType=$oldStart; OldStatus=$oldStatus; NewStartType='Disabled'; Reason=$Reason }
}

# ---------------------------------------------------------------- generic action
function Invoke-BTAction {
    <#
        Generic tracked action. -Action runs only in Apply mode. -Undo is a hashtable stored
        in changes.json and interpreted by Restore-BlueTeam.ps1 (Kind decides how).
    #>
    param(
        [Parameter(Mandatory)][string]$Description,
        [Parameter(Mandatory)][scriptblock]$Action,
        [Parameter(Mandatory)][hashtable]$Undo
    )
    Write-BT "CHANGE  $Description" -Level Change
    if ($script:BTApply) {
        try { & $Action } catch { Write-BT "Failed: $Description : $($_.Exception.Message)" -Level Error; return $false }
    }
    $Undo['Reason'] = $Description
    Add-BTChange $Undo
    return $true
}

# ---------------------------------------------------------------- misc
function Get-BTListeningPorts {
    <# Non-loopback TCP listeners and UDP endpoints with owning process. #>
    $procs = @{}
    Get-Process | ForEach-Object { $procs[$_.Id] = $_.ProcessName }
    $loop = @('127.0.0.1','::1')
    $tcp = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Where-Object { $loop -notcontains $_.LocalAddress } |
        ForEach-Object { [pscustomobject]@{ Protocol='TCP'; Port=[int]$_.LocalPort; Address=$_.LocalAddress; PID=$_.OwningProcess; Process=$procs[[int]$_.OwningProcess] } }
    $udp = Get-NetUDPEndpoint -ErrorAction SilentlyContinue |
        Where-Object { $loop -notcontains $_.LocalAddress -and $_.LocalPort -lt 49152 } |
        ForEach-Object { [pscustomobject]@{ Protocol='UDP'; Port=[int]$_.LocalPort; Address=$_.LocalAddress; PID=$_.OwningProcess; Process=$procs[[int]$_.OwningProcess] } }
    @($tcp) + @($udp) | Where-Object { $_ } | Sort-Object Protocol, Port -Unique
}

function Test-BTFeatureInstalled {
    param([string]$Name)
    if (-not (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue)) { return $false }
    $f = Get-WindowsFeature -Name $Name -ErrorAction SilentlyContinue
    return [bool]($f -and $f.Installed)
}
