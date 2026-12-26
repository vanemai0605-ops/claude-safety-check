#Requires -Version 5.1
[CmdletBinding(SupportsShouldProcess, DefaultParameterSetName='Win32')]
param(
    [Parameter(Mandatory)][string]$AppId,
    [Parameter(Mandatory,ParameterSetName='Win32')][string[]]$ExecutablePaths,
    [Parameter(Mandatory,ParameterSetName='Appx')][string]$AppxName,
    [Parameter(Mandatory,ParameterSetName='Appx')][string[]]$AppxRelativePaths,
    [string[]]$PhysicalInterfaceAliases,
    [switch]$ReplaceExisting,
    [string[]]$RetirePaths,
    [switch]$Apply
)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'ProxyOnly.Common.ps1')
Assert-ProxyOnlyAppId -AppId $AppId
if ($RetirePaths -and -not $ReplaceExisting) {throw '-RetirePaths requires -ReplaceExisting.'}

$options=@{AppId=$AppId}
foreach($key in 'ExecutablePaths','AppxName','AppxRelativePaths','PhysicalInterfaceAliases'){
    if($PSBoundParameters.ContainsKey($key)){ $options[$key]=$PSBoundParameters[$key] }
}
$plan=@(New-ProxyOnlyPlan @options)
if(-not $plan.Count){throw 'The firewall plan is empty.'}
$names=@{}
foreach($item in $plan){
    if(-not $item.Name -or [Management.Automation.WildcardPattern]::ContainsWildcardCharacters($item.Name) -or
       $names.ContainsKey($item.Name) -or -not $item.Program -or $item.Program -eq 'Any' -or
       $item.Kind -notin 'IPv4','IPv6','Interface'){ throw 'Invalid proxy-only rule plan.' }
    $names[$item.Name]=$true
}

$action="Install $($plan.Count) outbound block rules"
if($ReplaceExisting){$action+=' and retire the previous set after verification'}
if($RetirePaths){$action+=". Drop protection for: $($RetirePaths -join ', ')"}
$targets=($plan.Program | Sort-Object -Unique) -join ', '
$mutex=$null
try {
    $write=$Apply -and $PSCmdlet.ShouldProcess("$AppId ($targets)",$action)
    if($write){
        Assert-ProxyOnlyAdministrator
        $mutex=Enter-ProxyOnlyLock -AppId $AppId
    }
    try {
        $old=@(Get-ProxyOnlyOwnedRules -AppId $AppId)
        $existingCount=$old.Count
    } catch {
        if($write){throw}
        $old=@()
        $existingCount='unknown'
        Write-Warning "Cannot verify existing rules. Preview only. $($_.Exception.Message)"
    }
    $prior=@($old | ForEach-Object { (Read-ProxyOnlyMarker $_).Program } | Sort-Object -Unique)
    $retiring=@($prior | Where-Object { $_ -notin $plan.Program })
    $accepted=@($RetirePaths | Where-Object {$_} | Sort-Object -Unique)
    $retirementApproved=$accepted.Count -eq $retiring.Count -and
        -not @($retiring | Where-Object {$_ -notin $accepted}).Count
    if(-not $write){
        if($old.Count -and -not $ReplaceExisting){Write-Warning 'Existing rules found. Use -ReplaceExisting only after reviewing all affected programs.'}
        if($ReplaceExisting -and -not $retirementApproved){Write-Warning 'Review RetiringPrograms. To drop coverage, pass exactly those approved paths to -RetirePaths.'}
        [pscustomobject]@{
            Action='Preview'; AppId=$AppId; Existing=$existingCount; ReplaceExisting=[bool]$ReplaceExisting
            ExistingPrograms=$prior; RetiringPrograms=$retiring
            ExistingNames=@($old | ForEach-Object {$_.Name}); Programs=@($plan.Program | Sort-Object -Unique); Plan=$plan
        }
        return
    }
    if($old.Count -and -not $ReplaceExisting){throw 'Rules already exist. Review them and use -ReplaceExisting to replace the whole AppId.'}
    if(-not $retirementApproved){
        throw 'Dropped executable list was not explicitly approved or has changed. Preview, then supply matching -RetirePaths. No rules changed.'
    }
    foreach($rule in $old){
        if(-not $rule.Name -or $names.ContainsKey($rule.Name) -or [Management.Automation.WildcardPattern]::ContainsWildcardCharacters($rule.Name)){
            throw 'Unsafe or overlapping previous rule identity.'
        }
    }
    $backup=Backup-ProxyOnlyFirewall
    if(-not $backup){throw 'No firewall backup was returned.'}
    $created=@()
    try {
        foreach($item in $plan){
            $settings=@{
                Name=$item.Name; Group=$item.Group; DisplayName=$item.DisplayName; Description=$item.Description
                PolicyStore='PersistentStore'; Program=$item.Program; Action='Block'; Direction='Outbound'
                Profile='Any'; Enabled='True'; Protocol='Any'; RemoteAddress=$item.RemoteAddress
            }
            if($item.Kind -eq 'Interface'){
                if(-not $item.InterfaceAlias){throw 'An interface rule needs an explicit alias.'}
                $settings.InterfaceAlias=$item.InterfaceAlias
            } elseif(-not $item.RemoteAddress -or $item.RemoteAddress -contains 'Any'){
                throw 'A strict rule needs explicit remote addresses.'
            }
            New-NetFirewallRule @settings -Confirm:$false -ErrorAction Stop | Out-Null
            $created+=$item.Name
        }
        # Only the newly planned generation can satisfy this check.
        $coverage=Get-ProxyOnlyCoverage -AppId $AppId -Plan $plan
        if($coverage.Status -ne 'pass'){throw "ActiveStore verification failed. $($coverage.Reasons -join ', ')"}
        foreach($item in $plan){
            $valid=@($coverage.Rules | Where-Object {
                $_.Name -eq $item.Name -and $_.Valid -eq $true -and $_.Program -eq $item.Program -and $_.Kind -eq $item.Kind
            })
            if($valid.Count -ne 1){throw "Expected an active rule for $($item.Name)."}
        }
    } catch {
        $failure=$_.Exception.Message
        # Roll back only successful creates that still belong to this AppId.
        if($created.Count){
            try {
                $owned=@(Get-ProxyOnlyOwnedRules -AppId $AppId)
                foreach($rule in $owned){
                    if($rule.Name -in $created){
                        Remove-NetFirewallRule -Name $rule.Name -PolicyStore PersistentStore -Confirm:$false -ErrorAction Stop
                    }
                }
            } catch { Write-Warning "New rules may remain. $($_.Exception.Message)" }
        }
        throw "Install failed. Previous rules were retained. Recheck $AppId. Backup: $backup. $failure"
    }

    # Once retirement starts, never roll back the verified replacement.
    if($old.Count){
        try {
            $owned=@(Get-ProxyOnlyOwnedRules -AppId $AppId)
            foreach($name in $created){if($name -notin $owned.Name){throw "New local rule missing: $name"}}
            foreach($rule in $old){
                $same=@($owned | Where-Object { $_.Name -eq $rule.Name -and $_.Description -ceq $rule.Description })
                if($same.Count -ne 1){throw "Previous rule identity changed: $($rule.Name)"}
            }
            foreach($rule in $old){
                Remove-NetFirewallRule -Name $rule.Name -PolicyStore PersistentStore -Confirm:$false -ErrorAction Stop
            }
        } catch {
            throw "Verified replacement retained. Previous rules may remain. Recheck $AppId. Backup: $backup. $($_.Exception.Message)"
        }
    }
    [pscustomobject]@{
        Action='Installed'; AppId=$AppId; Backup=$backup; Created=$created; Retired=$old.Count
        RetiredPrograms=$retiring; ActiveStore=$coverage.Status; DisconnectTested=$false
    }
} finally {
    if($mutex){$mutex.ReleaseMutex(); $mutex.Dispose()}
}
