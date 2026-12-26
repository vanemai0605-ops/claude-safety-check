#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName='Disable')]
param(
    [Parameter(Mandatory)][string]$AppId,
    [Parameter(ParameterSetName='Enable')][switch]$Enable,
    [Parameter(ParameterSetName='Delete')][switch]$Delete,
    [switch]$Apply
)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'ProxyOnly.Common.ps1')
Assert-ProxyOnlyAppId -AppId $AppId
$operation=if($Delete){'Delete'}elseif($Enable){'Enable'}else{'Disable'}
$mutex=$null
try {
    $write=$Apply -and $PSCmdlet.ShouldProcess("AppId $AppId in PersistentStore","$operation owned proxy-only rules")
    if($write){
        Assert-ProxyOnlyAdministrator
        $mutex=Enter-ProxyOnlyLock -AppId $AppId
    }
    try { $rules=@(Get-ProxyOnlyOwnedRules -AppId $AppId) }
    catch {
        if($write){throw}
        Write-Warning "Cannot verify existing rules. Preview only. $($_.Exception.Message)"
        [pscustomobject]@{Action='Preview'; Operation=$operation; AppId=$AppId; Existing='unknown'; Targets=@(); TargetPrograms=@()}
        return
    }
    $targets=@()
    foreach($rule in $rules){
        if(-not $rule.Name -or [Management.Automation.WildcardPattern]::ContainsWildcardCharacters($rule.Name)){
            throw 'Unsafe proxy-only rule identity.'
        }
        if([string]$rule.Enabled -notin 'True','False'){throw 'Unrecognized rule state. No changes made.'}
        if($Delete -or [string]$rule.Enabled -ne [string][bool]$Enable){$targets+=$rule.Name}
    }
    $canEnable=Test-ProxyOnlyGeneration $rules
    $requiresDisableFirst=$Delete -and @($rules | Where-Object {[string]$_.Enabled -eq 'True'}).Count -gt 0
    if ($requiresDisableFirst) {
        if ($write) {throw 'Disable the entire group before permanent deletion. No rules changed.'}
        Write-Warning 'First disable this group and verify it. Do not delete an enabled group.'
    }
    if ($Enable -and -not $canEnable) {
        if ($write) {throw 'Cannot enable an absent, incomplete or mixed generation. Review and rebuild the rule plan.'}
        Write-Warning 'No complete rule generation. Rebuild the plan before enabling.'
    }
    if(-not $write -or -not $targets.Count){
        $verified=$null
        if ($write -and $Enable) {
            $coverage=Get-ProxyOnlyCoverage -AppId $AppId
            if ($coverage.Status -ne 'pass') {throw 'Already enabled locally, but ActiveStore did not confirm complete dual-stack coverage.'}
            $verified='ActiveStore'
        }
        [pscustomobject]@{
            Action=if($write){'Unchanged'}else{'Preview'}; Operation=$operation
            AppId=$AppId; Existing=$rules.Count; Targets=$targets
            RequiresDisableFirst=$requiresDisableFirst; CanEnable=$canEnable; VerifiedStore=$verified
            TargetPrograms=@($rules | Where-Object { $_.Name -in $targets } | ForEach-Object { (Read-ProxyOnlyMarker $_).Program } | Sort-Object -Unique)
        }
        return
    }
    $backup=Backup-ProxyOnlyFirewall
    if(-not $backup){throw 'No firewall backup was returned.'}
    $changed=@()
    try {
        # A changed generation or a newly re-enabled rule invalidates the plan.
        $current=@(Get-ProxyOnlyOwnedRules -AppId $AppId)
        if ($current.Count -ne $rules.Count) {throw 'Rules changed during backup.'}
        foreach ($rule in $rules) {
            $same=@($current | Where-Object { $_.Name -eq $rule.Name -and $_.Description -ceq $rule.Description -and
                [string]$_.Enabled -eq [string]$rule.Enabled })
            if ($same.Count -ne 1) {throw 'Rule state or identity changed during backup.'}
        }
        foreach($name in $targets){
            $settings=@{Name=$name; PolicyStore='PersistentStore'; Confirm=$false; ErrorAction='Stop'}
            $changed+=$name
            switch($operation){
                'Disable' { Disable-NetFirewallRule @settings }
                'Enable'  { Enable-NetFirewallRule @settings }
                'Delete'  { Remove-NetFirewallRule @settings }
            }
        }
        $remaining=@(Get-ProxyOnlyOwnedRules -AppId $AppId)
        if($Delete){
            if($remaining.Count){throw 'Owned rules still exist after deletion.'}
        } else {
            foreach($rule in $rules){
                $matchesState=@($remaining | Where-Object {
                    $_.Name -eq $rule.Name -and [string]$_.Enabled -eq [string][bool]$Enable
                })
                if($matchesState.Count -ne 1){throw "Local state mismatch: $($rule.Name)"}
            }
            if ($Enable) {
                $coverage=Get-ProxyOnlyCoverage -AppId $AppId
                if ($coverage.Status -ne 'pass') {throw 'ActiveStore did not confirm complete dual-stack coverage.'}
            }
        }
    } catch {
        $failure=$_.Exception.Message
        # Restore only changes to the attempted rules in this same generation.
        # Deleted rules were disabled before entry. Never partially enable them.
        if(-not $Delete -and $changed.Count){
            try {
                $owned=@(Get-ProxyOnlyOwnedRules -AppId $AppId)
                foreach($rule in $owned){
                    if ($rule.Name -notin $changed) {continue}
                    $original=@($rules | Where-Object { $_.Name -eq $rule.Name -and $_.Description -ceq $rule.Description })
                    if ($original.Count -ne 1) {Write-Warning "Identity changed. Skipping recovery of $($rule.Name)."; continue}
                    if($operation -eq 'Disable' -and [string]$rule.Enabled -eq 'False'){
                        Enable-NetFirewallRule -Name $rule.Name -PolicyStore PersistentStore -Confirm:$false -ErrorAction Stop
                    } elseif ($operation -eq 'Enable' -and [string]$rule.Enabled -eq 'True') {
                        Disable-NetFirewallRule -Name $rule.Name -PolicyStore PersistentStore -Confirm:$false -ErrorAction Stop
                    }
                }
            } catch {Write-Warning "Could not fully restore previous rule states. $($_.Exception.Message)"}
        }
        throw "$operation incomplete for $AppId. Recheck rules before use. Backup: $backup. $failure"
    }
    [pscustomobject]@{
        Action=$operation; AppId=$AppId; Changed=$changed; Backup=$backup
        VerifiedStore=if($Enable){'ActiveStore'}else{'PersistentStore'}; DisconnectTested=$false
    }
} finally {
    if($mutex){$mutex.ReleaseMutex(); $mutex.Dispose()}
}
