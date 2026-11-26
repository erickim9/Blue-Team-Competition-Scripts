<#
.SYNOPSIS
    Pre-flight check for the toolkit. Changes NOTHING and does not need admin.

.DESCRIPTION
    * Parses every .ps1 for syntax errors (Windows PowerShell 5.1).
    * Asks AMSI / Defender to scan every script WITHOUT running it, so you find out before
      the competition whether the local AV signatures would block a script.
      (Detection tools look a lot like attack tools to AV.)
    * Checks that config\detections.json decodes.

    If a script is reported as BLOCKED, either add a Defender exclusion for the toolkit
    folder on that server or tell us which file so the trigger can be split out.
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
        # Defining (not calling) a function forces an AMSI scan of the whole text.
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
