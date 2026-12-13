<#
.SYNOPSIS
    Quick check before a comp. Changes nothing and doesn't need admin.

.DESCRIPTION
    Parses every script and has Defender/AMSI scan it without running it, so you find
    out now if AV on that box is going to block something. Also makes sure the config
    files load.

    If a script shows up as blocked, add a Defender exclusion for the toolkit folder
    on that box.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\tools\Test-BlueTeamToolkit.ps1
#>
$root = Split-Path $PSScriptRoot -Parent
$req = '(?m)^' + [char]35 + 'Req' + 'uires.*$'
$bad = 0
Write-Host "PowerShell $($PSVersionTable.PSVersion) on $((Get-CimInstance Win32_OperatingSystem).Caption)"
# tools\ci holds the CI test (simulated attacks) - it is not deployed, so not scanned
foreach ($f in Get-ChildItem $root -Recurse -Include *.ps1 | Where-Object { $_.FullName -notmatch '\\tools\\ci\\' }) {
    $errs = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$null, [ref]$errs)
    if ($errs.Count) { $bad++; Write-Host ("PARSE  FAIL  {0}: {1} (line {2})" -f $f.Name, $errs[0].Message, $errs[0].Extent.StartLineNumber) -ForegroundColor Red; continue }
    $body = (Get-Content $f.FullName -Raw) -replace $req, ''
    try {
        # defining the function (not calling it) is enough to make AMSI scan it
        . ([scriptblock]::Create("function __bt_amsi_probe {`n$body`n}"))
        Write-Host ("OK           {0}" -f $f.Name) -ForegroundColor Green
    } catch {
        $bad++
        $why = if ($_.Exception.Message -match 'malicious') { 'BLOCKED BY AV/AMSI' } else { $_.Exception.Message }
        Write-Host ("AMSI   FAIL  {0}: {1}" -f $f.Name, $why) -ForegroundColor Red
    }
}
try {
    $n = @((Get-Content (Join-Path $root 'config\detections.json') -Raw | ConvertFrom-Json).rules | ForEach-Object { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($_.pattern_b64)) } | Where-Object { [regex]::new($_) }).Count
    Write-Host "OK           detections.json ($n rules)" -ForegroundColor Green
} catch { $bad++; Write-Host "FAIL         detections.json: $($_.Exception.Message)" -ForegroundColor Red }
try { [void]([xml](Get-Content (Join-Path $root 'config\sysmon-blueteam.xml') -Raw)); Write-Host 'OK           sysmon-blueteam.xml' -ForegroundColor Green } catch { $bad++; Write-Host "FAIL         sysmon-blueteam.xml: $($_.Exception.Message)" -ForegroundColor Red }
if ($bad) { Write-Host "`n$bad problem(s) found." -ForegroundColor Red; exit 1 } else { Write-Host "`nAll checks passed." -ForegroundColor Green }
