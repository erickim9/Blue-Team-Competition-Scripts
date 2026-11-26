<#
    BlueTeam.Defender.ps1 - Microsoft Defender section of Invoke-BlueTeamHardening.ps1.
    Dot-sourced by the hardening script (shares its session / change tracking).
    Kept in its own file so AV heuristics scan it separately from the firewall section.
#>
# =====================================================================================
# 9. Microsoft Defender (no blocking: ASR rules in AUDIT mode)
# =====================================================================================
if (-not $SkipDefender -and (Get-Command Get-MpPreference -ErrorAction SilentlyContinue)) {
    Write-BT 'Microsoft Defender' -Level Head
    $wd = Get-Service WinDefend -ErrorAction SilentlyContinue
    if (-not $wd) { Write-BT 'Defender service not present - skipping' -Level Skip }
    else {
        # Policy keys red teams use to kill Defender
        $pol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'
        foreach ($v in 'DisableAntiSpyware','DisableAntiVirus') { $x = Get-BTRegValue $pol $v; if ($x -and [int]$x.Value -ne 0) { Remove-BTRegistryValue $pol $v -Reason "Remove Defender kill-switch policy $v" } }
        foreach ($v in 'DisableRealtimeMonitoring','DisableBehaviorMonitoring','DisableOnAccessProtection','DisableScanOnRealtimeEnable','DisableIOAVProtection') {
            $x = Get-BTRegValue "$pol\Real-Time Protection" $v
            if ($x -and [int]$x.Value -ne 0) { Remove-BTRegistryValue "$pol\Real-Time Protection" $v -Reason "Remove Defender policy $v" }
        }
        if ($wd.Status -ne 'Running') { Add-BTFinding 'Defender' "WinDefend service is $($wd.Status)." 'High' 'Start-Service WinDefend (unless a 3rd-party AV is in use).' }
        try {
            $mp = Get-MpPreference -ErrorAction Stop
            $wanted = [ordered]@{ DisableRealtimeMonitoring=$false; DisableBehaviorMonitoring=$false; DisableIOAVProtection=$false; DisableScriptScanning=$false; DisableBlockAtFirstSeen=$false }
            foreach ($k in $wanted.Keys) {
                if ([bool]$mp.$k -ne $wanted[$k]) {
                    $old = [bool]$mp.$k
                    [void](Invoke-BTAction -Description "Defender $k -> $($wanted[$k])" -Action ([scriptblock]::Create("Set-MpPreference -$k `$$($wanted[$k])")) -Undo @{ Kind='MpPreference'; Name=$k; OldValue=$old })
                } else { Write-BT "OK      Defender $k" -Level Ok }
            }
            if ([int]$mp.PUAProtection -eq 0) {
                [void](Invoke-BTAction -Description 'Defender PUA protection in AUDIT mode' -Action { Set-MpPreference -PUAProtection AuditMode } -Undo @{ Kind='MpPreference'; Name='PUAProtection'; OldValue=0 })
            }
            # ASR rules - AUDIT only (2). Never downgrades a rule that is already Enabled (1).
            $asr = [ordered]@{
                '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' = 'Credential stealing from LSASS'
                'd1e49aac-8f56-4280-b9ba-993a6d77406c' = 'Process creation from PSExec/WMI'
                'e6db77e5-3df2-4cf1-b95a-636979351e5b' = 'Persistence via WMI event subscription'
                '56a863a9-875e-4185-98a7-b882c64b5ce5' = 'Abuse of vulnerable signed drivers'
                '5beb7efe-fd9a-4556-801d-275e5ffc04cc' = 'Obfuscated scripts'
                'd3e037e1-3eb8-44c8-a917-57927947596d' = 'JS/VBS launching downloaded executables'
                'd4f940ab-401b-4efc-aadc-ad5f3c50688a' = 'Office creating child processes'
                'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4' = 'Untrusted processes from USB'
                'c1db55ab-c21a-4637-bb3f-a12568109d35' = 'Advanced ransomware protection'
            }
            $have = @{}
            if ($mp.AttackSurfaceReductionRules_Ids) { for ($i = 0; $i -lt @($mp.AttackSurfaceReductionRules_Ids).Count; $i++) { $have[@($mp.AttackSurfaceReductionRules_Ids)[$i].ToLower()] = @($mp.AttackSurfaceReductionRules_Actions)[$i] } }
            foreach ($id in $asr.Keys) {
                if ($have.ContainsKey($id)) { Write-BT "OK      ASR '$($asr[$id])' already configured (action $($have[$id]))" -Level Ok; continue }
                [void](Invoke-BTAction -Description "ASR rule AUDIT: $($asr[$id])" -Action ([scriptblock]::Create("Add-MpPreference -AttackSurfaceReductionRules_Ids $id -AttackSurfaceReductionRules_Actions AuditMode")) -Undo @{ Kind='AsrRule'; Id=$id })
            }
            # Exclusions are a favourite red-team trick
            $ex = @()
            foreach ($t in 'ExclusionPath','ExclusionProcess','ExclusionExtension','ExclusionIpAddress') { foreach ($v in @($mp.$t)) { if ($v -and $v -notmatch '^N/A') { $ex += [pscustomobject]@{ Type=$t; Value=$v } } } }
            foreach ($e in $ex) {
                if ($RemoveDefenderExclusions) {
                    $t = $e.Type; $v = $e.Value -replace "'", "''"
                    [void](Invoke-BTAction -Description "Remove Defender $t '$($e.Value)'" -Action ([scriptblock]::Create("Remove-MpPreference -$t '$v'")) -Undo @{ Kind='MpExclusion'; Type=$t; Value=$e.Value })
                } else { Add-BTFinding 'Defender' "Exclusion $($e.Type): $($e.Value)" 'High' 'Verify it is legitimate; -RemoveDefenderExclusions removes all.' }
            }
        } catch { Write-BT "Defender query failed (passive mode / 3rd-party AV?): $($_.Exception.Message)" -Level Warn }
    }
}

