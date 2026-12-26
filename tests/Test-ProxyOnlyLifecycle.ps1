#Requires -Version 5.1
# No Pester dependency. Execute only the two entry points, with the common
# module import removed and every external command limited to local mocks.
$ErrorActionPreference='Stop'
$dir=Join-Path (Split-Path -Parent $PSScriptRoot) 'claude-safety-check\scripts'
function Read-TestEntry([string]$file){
    $body=[IO.File]::ReadAllText((Join-Path $dir $file))
    $import=". (Join-Path `$PSScriptRoot 'ProxyOnly.Common.ps1')"
    if(-not $body.Contains($import)){throw 'Entry point import changed. Update the harness before running.'}
    $block=[scriptblock]::Create($body.Replace($import,''))
    $allowed=@(
        'Sort-Object','Where-Object','ForEach-Object','Write-Warning','Out-Null',
        'Assert-ProxyOnlyAppId','Assert-ProxyOnlyAdministrator','Get-ProxyOnlyOwnedRules','Get-ProxyOnlyCoverage','Read-ProxyOnlyMarker',
        'New-ProxyOnlyPlan','Enter-ProxyOnlyLock','Backup-ProxyOnlyFirewall','Test-ProxyOnlyGeneration',
        'New-NetFirewallRule','Disable-NetFirewallRule','Enable-NetFirewallRule','Remove-NetFirewallRule'
    )
    foreach($cmd in $block.Ast.FindAll({param($node) $node -is [Management.Automation.Language.CommandAst]},$true)){
        $name=$cmd.GetCommandName()
        if($name -notin $allowed){throw "Harness rejects command: $name"}
        if($name -match 'Firewall|ProxyOnly' -and (Get-Command $name).CommandType -ne 'Function'){
            throw "Mock unavailable: $name"
        }
    }
    return $block
}
function Reset-Model {
    $script:model=@{ Existing=@{}; Events=@(); Fault=''; Group='Test'; Admin=$true; Locked=$false }
}
function Assert-ProxyOnlyAppId($AppId){if($AppId -ne 'App'){throw 'bad id'}}
function Read-ProxyOnlyMarker($rule){[pscustomobject]@{Program=if($rule.Program){$rule.Program}else{'C:\Test\Original.exe'}}}
function Test-ProxyOnlyGeneration($Rules){$Rules.Count -gt 0 -and $model.Fault -ne 'missing-v6'}
function Assert-ProxyOnlyAdministrator {if(-not $model.Admin){throw 'not admin'}}
function Enter-ProxyOnlyLock($AppId){
    if($model.Locked){throw 'lock not released'}
    $model.Locked=$true
    $lock=[pscustomobject]@{}
    $lock | Add-Member ScriptMethod ReleaseMutex {$model.Locked=$false}
    $lock | Add-Member ScriptMethod Dispose {}
    return $lock
}
function Backup-ProxyOnlyFirewall {
    if(-not $model.Locked){throw 'missing lock'}
    $model.Events+='backup'
    if($model.Fault -eq 'backup'){throw 'backup failure'}
    return 'fake.wfw'
}
function Get-ProxyOnlyOwnedRules($AppId){
    if($model.Fault -eq 'query'){throw 'query failure'}
    foreach($rule in $model.Existing.Values){if($rule.Group -eq $model.Group){$rule.PSObject.Copy()}}
}
function New-ProxyOnlyPlan($AppId,$ExecutablePaths,$AppxName,$AppxRelativePaths,$PhysicalInterfaceAliases){
    if($AppxName){$ExecutablePaths=@($AppxRelativePaths | ForEach-Object {"C:\Store\$AppxName\$_"})}
    $index=0
    foreach($program in $ExecutablePaths){
        $index++
        $kinds=@('IPv4','IPv6')
        if($PhysicalInterfaceAliases){$kinds+='Interface'}
        foreach($kind in $kinds){
            [pscustomobject]@{
                Name="new-$index-$kind"; Group=$model.Group; DisplayName='demo'; Description='owned'
                Program=$program; Kind=$kind; InterfaceAlias=$PhysicalInterfaceAliases
                RemoteAddress=if($kind -eq 'Interface'){'Any'}else{'example'}
            }
        }
    }
}
function Get-ProxyOnlyCoverage($AppId,$Plan){
    $model.Events+='verify'
    foreach($item in $Plan){if(-not $model.Existing.ContainsKey($item.Name)){throw 'new rule missing'}}
    [pscustomobject]@{
        Status=if($model.Fault -eq 'coverage'){'unknown'}else{'pass'}
        Rules=@($Plan | ForEach-Object {
            [pscustomobject]@{Name=$_.Name; Kind=$_.Kind; Program=$_.Program; Valid=($model.Fault -ne $_.Kind)}
        })
    }
}
function Assert-Write($PolicyStore,$Name){
    if($PolicyStore -ne 'PersistentStore' -or -not $model.Locked -or
       $model.Events -notcontains 'backup' -or $Name -notmatch '^(old|new-\d+-(IPv4|IPv6|Interface))$'){
        throw 'unscoped write'
    }
}
function New-NetFirewallRule {
    [CmdletBinding(SupportsShouldProcess)]
    param($Name,$PolicyStore,$Group,$DisplayName,$Description,$Action,$Direction,$Profile,$Protocol,
          $RemoteAddress,$InterfaceAlias,$Enabled,$Program)
    Assert-Write $PolicyStore $Name
    if($Action -ne 'Block' -or $Direction -ne 'Outbound' -or $Profile -ne 'Any' -or $Protocol -ne 'Any' -or
       $Enabled -ne 'True' -or -not $Program -or -not $RemoteAddress -or $model.Existing.ContainsKey($Name) -or
       (($Name -like '*Interface') -ne [bool]$InterfaceAlias)){throw 'invalid writes'}
    if($model.Fault -eq "create-$Name"){throw 'create failure'}
    $model.Events+="created-$Name"
    $model.Existing[$Name]=[pscustomobject]@{Name=$Name; Enabled=$Enabled; Group=$Group; Program=$Program; Description=$Description}
}
function Remove-NetFirewallRule {
    [CmdletBinding(SupportsShouldProcess)] param($Name,$PolicyStore)
    Assert-Write $PolicyStore $Name
    if($model.Fault -eq "remove-$Name"){throw 'remove failure'}
    if($model.Fault -eq 'second-delete' -and $model.Events -like 'removed-*'){throw 'delete failure'}
    $model.Events+="removed-$Name"
    $model.Existing.Remove($Name)
}
function Disable-NetFirewallRule {
    [CmdletBinding(SupportsShouldProcess)] param($Name,$PolicyStore)
    Assert-Write $PolicyStore $Name
    if($model.Fault -eq 'second-disable' -and $model.Events -like 'disabled-*'){throw 'disable failure'}
    $model.Events+="disabled-$Name"
    $model.Existing[$Name].Enabled='False'
}
function Enable-NetFirewallRule {
    [CmdletBinding(SupportsShouldProcess)] param($Name,$PolicyStore)
    Assert-Write $PolicyStore $Name
    if($model.Fault -eq 'second-enable' -and $model.Events -like 'enabled-*'){throw 'enable failure'}
    $model.Events+="enabled-$Name"
    $model.Existing[$Name].Enabled='True'
}
function Assert-Case([bool]$ok,[string]$label){
    if(-not $ok -or $model.Locked){throw "Failed: $label. $($model.Events -join ', ')"}
    "PASS $label"
}
function Assert-Thrown([scriptblock]$test,[string]$pattern){
    try { & $test | Out-Null }
    catch { if($_.Exception.Message -match $pattern){return}; throw }
    throw "Expected failure: $pattern"
}
function Set-Old {
    $model.Existing.old=[pscustomobject]@{Name='old'; Group=$model.Group; Enabled='True'; Program='C:\Test\Original.exe'; Description='original'}
    $model.Existing.other=[pscustomobject]@{Name='unrelated'; Group='other'; Enabled='True'}
}

$install=Read-TestEntry 'Install-ProxyOnly.ps1'
$remove=Read-TestEntry 'Remove-ProxyOnly.ps1'
$params=@{AppId='App'; ExecutablePaths=@('C:\Test\One.exe','C:\Test\Helper.exe'); PhysicalInterfaceAliases='Wi-Fi'}
$retire='C:\Test\Original.exe'
Reset-Model
Set-Old
$model.Admin=$false
$preview=& $install @params -ReplaceExisting
$null=& $install @params -Apply -WhatIf -ReplaceExisting
$disablePreview=& $remove -AppId App
$null=& $remove -AppId App -Delete -Apply -WhatIf
Assert-Case ($preview.Action -eq 'Preview' -and $preview.Plan.Count -eq 6 -and -not $model.Events.Count) 'preview without elevation, backup or mutations'
Assert-Case ($disablePreview.TargetPrograms[0] -eq 'C:\Test\Original.exe' -and $preview.ExistingPrograms[0] -eq 'C:\Test\Original.exe') 'identify impacted executables before replacement or disable'
Assert-Case ($preview.RetiringPrograms.Count -eq 1 -and $preview.RetiringPrograms[0] -eq $retire) 'identify exact paths losing coverage'
$model.Fault='query'
$preview=& $install -AppId App -AppxName Demo -AppxRelativePaths 'app\test.exe' -WhatIf -WarningAction SilentlyContinue
Assert-Case ($preview.Existing -eq 'unknown' -and $preview.Plan[0].Program -eq 'C:\Store\Demo\app\test.exe') 'Appx plan with restricted policy access'
Assert-Thrown { & $install @params -Apply } 'not admin'
$model.Admin=$true
Assert-Thrown { & $install @params -ReplaceExisting -Apply } 'query failure'
Assert-Thrown { & $remove -AppId App -Apply } 'query failure'
$model.Fault=''
Assert-Thrown { & $install @params -Apply } 'already exist'
Assert-Thrown { & $install @params -ReplaceExisting -Apply } 'RetirePaths'
Assert-Thrown { & $install @params -ReplaceExisting -RetirePaths 'C:\Test\*.exe' -Apply } 'RetirePaths'
Assert-Thrown { & $install @params -ReplaceExisting -RetirePaths @($retire,'C:\Test\Extra.exe') -Apply } 'RetirePaths'
Assert-Case (-not $model.Events.Count) 'reject silent retirement, wildcard or mismatched approval without backup or policy write'
Assert-Case (-not $model.Events.Count) 'failed preconditions stop writes'
foreach($failure in 'backup','create-new-1-IPv6','coverage','Interface'){
    Reset-Model
    Set-Old
    $model.Fault=$failure
    Assert-Thrown { & $install @params -ReplaceExisting -RetirePaths $retire -Apply } 'backup failure|Install failed'
    Assert-Case ($model.Existing.Count -eq 2 -and $model.Existing.old.Enabled -eq 'True' -and $model.Existing.other) "retain old set on $failure"
}
Reset-Model
Set-Old
$model.Fault='remove-old'
Assert-Thrown { & $install @params -ReplaceExisting -RetirePaths $retire -Apply } 'replacement retained'
Assert-Case ($model.Existing.Count -eq 8 -and $model.Events[-1] -eq 'verify') 'retirement failure retains verified replacement'
Reset-Model
Set-Old
$applied=& $install @params -ReplaceExisting -RetirePaths $retire -Apply
Assert-Case ($applied.Created.Count -eq 6 -and $model.Events[-2] -eq 'verify' -and
    $model.Events[-1] -eq 'removed-old' -and $model.Existing.Count -eq 7) 'replacement order and scope'
$model.Fault='second-disable'
Assert-Thrown { & $remove -AppId App -Apply } 'disable failure'
Assert-Case (@($model.Existing.Values | Where-Object Enabled -eq 'False').Count -eq 0 -and
    $model.Events[-1] -like 'enabled-*') 'partial disable restores prior protection'
$preview=& $remove -AppId App -Delete
Assert-Thrown { & $remove -AppId App -Delete -Apply } 'Disable the entire group'
Assert-Case ($preview.RequiresDisableFirst -and $model.Existing.Count -eq 7) 'deletion requires prior disable'
$model.Fault=''
$result=& $remove -AppId App -Apply
Assert-Case ($result.Action -eq 'Disable' -and $result.Changed.Count -eq 6 -and $model.Existing.other.Enabled -eq 'True') 'reversible disable'
$result=& $remove -AppId App -Apply
Assert-Case ($result.Action -eq 'Unchanged') 'disable is idempotent'
$model.Fault='backup'
Assert-Thrown { & $remove -AppId App -Delete -Apply } 'backup failure'
Assert-Case ($model.Existing.Count -eq 7) 'failed backup blocks deletion'
$model.Fault='missing-v6'
Assert-Thrown { & $remove -AppId App -Enable -Apply } 'incomplete'
Assert-Case (@($model.Existing.Values | Where-Object Enabled -eq 'False').Count -eq 6) 'reject incomplete generation before enabling'
foreach($fault in 'second-enable','coverage'){
    $model.Fault=$fault
    $model.Events=@()
    Assert-Thrown { & $remove -AppId App -Enable -Apply } 'enable failure|ActiveStore'
    Assert-Case (@($model.Existing.Values | Where-Object Enabled -eq 'False').Count -eq 6 -and
        $model.Events[-1] -like 'disabled-*' -and $model.Existing.other.Enabled -eq 'True') "restore disabled state on $fault"
}
$model.Fault=''
$result=& $remove -AppId App -Enable -Apply
Assert-Case ($result.VerifiedStore -eq 'ActiveStore' -and $result.Changed.Count -eq 6 -and $model.Existing['new-1-IPv6'].Enabled -eq 'True') 'enable owned rules and verify active coverage'
$model.Fault='coverage'
Assert-Thrown { & $remove -AppId App -Enable -Apply } 'ActiveStore'
Assert-Case ($model.Events[-1] -eq 'verify') 'verify effective policy even when already enabled'
$model.Fault=''
$null=& $remove -AppId App -Apply
$model.Fault='second-delete'
Assert-Thrown { & $remove -AppId App -Delete -Apply } 'delete failure'
Assert-Case (@($model.Existing.Values | Where-Object Enabled -eq 'False').Count -eq 5 -and
    $model.Existing.other.Enabled -eq 'True') 'failed partial deletion cannot leave partially active protection'
$model.Fault=''
$result=& $remove -AppId App -Delete -Apply
Assert-Case ($result.Changed.Count -eq 5 -and $model.Existing.Count -eq 1 -and $model.Existing.other) 'retry deletion affects remaining owned rules only'
Assert-Thrown { & $remove -AppId App -Enable -Apply } 'absent'
Assert-Case ($model.Existing.Count -eq 1) 'cannot enable missing group'
Reset-Model
Set-Old
$model.Existing.old.Program='C:\Test\One.exe'
$applied=& $install @params -ReplaceExisting -Apply
Assert-Case ($applied.Retired -eq 1 -and -not $applied.RetiredPrograms.Count) 'in-place renewal preserves path without retirement confirmation'
Reset-Model
$applied=& $install -AppId App -AppxName Demo -AppxRelativePaths 'app\test.exe' -Apply
Assert-Case ($applied.Created.Count -eq 2 -and $model.Existing.Count -eq 2 -and $model.Events[-1] -eq 'verify') 'fresh Appx without optional interface'
