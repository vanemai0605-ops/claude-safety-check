#Requires -Version 5.1
# Local fixtures only. No real firewall command or destructive entry point.
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path $PSScriptRoot -Parent) 'claude-safety-check\scripts\ProxyOnly.Common.ps1')
$exe=(Get-Process -Id $PID).Path
$fixture=Split-Path $exe
function Get-AppxPackage($Name,$ErrorAction){[pscustomobject]@{Name='Sample.Tools';InstallLocation=$fixture}}
function Get-NetAdapter([switch]$Physical,$ErrorAction){[pscustomobject]@{Name='Test Wi-Fi'}}
function Get-NetFirewallRule($PolicyStore,$Name,[switch]$TracePolicyStore,$ErrorAction) {
    if ($fault -eq 'denied') {throw 'access denied'}
    if ($fault -eq 'absent') {return}
    foreach ($row in $script:plan) {
        if ($row.Name -notlike $Name) {continue}
        if ($fault -eq 'missing-v6' -and $row.Kind -eq 'IPv6') {continue}
        if ($fault -eq 'missing-interface' -and $row.Kind -eq 'Interface') {continue}
        if ($fault -eq 'active-missing' -and $PolicyStore -eq 'ActiveStore') {continue}
        $copy=$row.PSObject.Copy()
        $copy | Add-Member -NotePropertyMembers @{
            PolicyStoreSourceType='Local'; Direction='Outbound'; Action='Block'
            PrimaryStatus='OK'; Profile='Any'; Enabled='True'; EnforcementStatus=@('ProfileInactive','Enforced')
        }
        if ($fault -eq 'foreign') { $copy.Group='Other' }
        if ($fault -eq 'bad-description') { $copy.Description='Not managed' }
        if ($fault -eq 'wrong-direction') { $copy.Direction='Inbound' }
        if ($fault -eq 'inactive') { $copy.EnforcementStatus=@('ProfileInactive') }
        if ($fault -eq 'disabled') { $copy.Enabled='False' }
        if ($fault -eq 'blocked-merge') { $copy.EnforcementStatus=@('Enforced','LocalFirewallRulesNotAllowed') }
        if ($fault -eq 'different-app' -and $PolicyStore -eq 'ActiveStore') { $copy.Program='C:\Other.exe' }
        if ($fault -eq 'only-public') { $copy.Profile='Public' }
        $copy
    }
}
function Get-NetFirewallProfile($PolicyStore,$ErrorAction){
    if($PolicyStore -ne 'ActiveStore'){throw 'Wrong policy store'}
    foreach($f in 'Domain','Private','Public'){
        $profile=[pscustomobject]@{Name=$f; Enabled=($fault -ne 'firewall-off'); AllowLocalFirewallRules='True';DisabledInterfaceAliases='NotConfigured'}
        if($f -eq 'Public'){
            switch($fault){
                'missing-aliases' {$profile.PSObject.Properties.Remove('DisabledInterfaceAliases')}
                'invalid-aliases' {$profile.DisabledInterfaceAliases=42}
                'excluded' {$profile.DisabledInterfaceAliases='Test Wi-Fi'}
                'other-adapter' {$profile.DisabledInterfaceAliases='Old Alias'}
                'route-denied' {$profile.DisabledInterfaceAliases='Test Wi-Fi'}
            }
        }
        $profile
    }
}
function Get-NetRoute($PolicyStore,$ErrorAction){
    if($PolicyStore -ne 'ActiveStore' -or $fault -eq 'route-denied'){throw 'unavailable'}
    [pscustomobject]@{DestinationPrefix='0.0.0.0/0';InterfaceAlias='Test Wi-Fi';InterfaceIndex=2;State='Alive'}
}
function Get-NetConnectionProfile($ErrorAction){
    [pscustomobject]@{NetworkCategory='Public';InterfaceAlias='Test Wi-Fi';InterfaceIndex=2}
}
function Get-NetFirewallApplicationFilter($AssociatedNetFirewallRule,$ErrorAction){
    [pscustomobject]@{Program=$AssociatedNetFirewallRule.Program;Package=$null}
}
function Get-NetFirewallPortFilter($AssociatedNetFirewallRule,$ErrorAction){
    [pscustomobject]@{Protocol=if($fault -eq 'udp-only'){'UDP'}else{'Any'};LocalPort='Any';RemotePort=if($fault -eq '53-only'){'53'}else{'Any'};DynamicTarget='Any'}
}
function Get-NetFirewallServiceFilter($AssociatedNetFirewallRule,$ErrorAction){[pscustomobject]@{Service='Any'}}
function Get-NetFirewallInterfaceTypeFilter($AssociatedNetFirewallRule,$ErrorAction){[pscustomobject]@{InterfaceType='Any'}}
function Get-NetFirewallSecurityFilter($AssociatedNetFirewallRule,$ErrorAction){
    [pscustomobject]@{Authentication='NotRequired';Encryption='NotRequired';LocalUser='Any';RemoteUser='Any';RemoteMachine='Any'}
}
function Get-NetFirewallInterfaceFilter($AssociatedNetFirewallRule,$ErrorAction){
    [pscustomobject]@{InterfaceAlias=if ($fault -eq 'wrong-alias'){'Narrow'}elseif($AssociatedNetFirewallRule.Kind -eq 'Interface'){'Test Wi-Fi'}else{'Any'}}
}
function Get-NetFirewallAddressFilter($AssociatedNetFirewallRule,$ErrorAction){
    $addresses=$AssociatedNetFirewallRule.RemoteAddress
    if($fault -eq 'wrong-address') { $addresses='Any' }
    if($fault -eq 'prefix' -and $AssociatedNetFirewallRule.Kind -eq 'IPv4') {
        $addresses=@('128.0.0.0/1','0.0.0.1-126.255.255.255')
    }
    [pscustomobject]@{LocalAddress='Any';RemoteAddress=$addresses}
}
function Assert-CoverageTest([bool]$result,[string]$name){
    if(-not $result){throw "Failed: $name"}
    "PASS $name"
}
function Assert-InvalidPlan([scriptblock]$case,[string]$name){
    $rejected=$false
    try{& $case | Out-Null}catch{$rejected=$true}
    Assert-CoverageTest $rejected $name
}
foreach ($bad in 'test.*','name]','bad id','../bad','a.b',''){
    Assert-InvalidPlan {Assert-ProxyOnlyAppId $bad} "reject id [$bad]"
}
Assert-InvalidPlan {New-ProxyOnlyPlan -AppId Demo -ExecutablePaths '\\server\share\a.exe'} 'reject UNC'
Assert-InvalidPlan {New-ProxyOnlyPlan -AppId Demo -ExecutablePaths $exe -PhysicalInterfaceAliases '*'} 'reject wildcard alias'
Assert-InvalidPlan {New-ProxyOnlyPlan -AppId Demo -AppxName 'Sample.Tools' -AppxRelativePaths '..\bad.exe'} 'reject traversal'
Assert-InvalidPlan {New-ProxyOnlyPlan -AppId Demo -AppxName 'Sample.*' -AppxRelativePaths 'bad.exe'} 'reject wildcard package'
$packagePlan=@(New-ProxyOnlyPlan -AppId Demo -AppxName 'Sample.Tools' -AppxRelativePaths (Split-Path $exe -Leaf))
Assert-CoverageTest ($packagePlan.Count -eq 2 -and $packagePlan[0].Program -eq $exe) 'current Appx location'
$plan=@(New-ProxyOnlyPlan -AppId Demo -ExecutablePaths @($exe,$exe) -PhysicalInterfaceAliases 'Test Wi-Fi')
Assert-CoverageTest ($plan.Count -eq 3 -and $plan[0].Name -ne $packagePlan[0].Name) 'deduplicate and create unique generations'
Assert-CoverageTest (($plan[0].RemoteAddress -join ',') -eq '0.0.0.1-126.255.255.255,128.0.0.0-255.255.255.255') 'IPv4 loopback excluded'
Assert-CoverageTest (($plan[1].RemoteAddress -join ',') -eq '::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff') 'IPv6 loopback excluded'
$fault=''
$valid=Get-ProxyOnlyCoverage -AppId Demo -Plan $plan
Assert-CoverageTest ($valid.Status -eq 'pass' -and $valid.Rules.Count -eq 3) "planned generation verification $($valid.Reasons)"
foreach($fault in 'excluded','other-adapter','route-denied','missing-aliases','invalid-aliases'){
    $expected=if($fault -eq 'excluded'){'review'}else{'unknown'}
    foreach($check in @((Get-ProxyOnlyCoverage -AppId Demo -Plan $plan),(Get-ProxyOnlyCoverage -AppId Demo))){
        Assert-CoverageTest ($check.Status -eq $expected -and $check.Reasons.Count -eq 1 -and
            ($check.Reasons -join '') -notmatch 'Test Wi-Fi|Old Alias') "$fault must prevent pass without returning alias"
    }
    $runtime=Get-ProxyOnlyRuntimeCoverage -ExecutablePaths $exe -AppIds @('Demo') -RuntimePaths @()
    Assert-CoverageTest ($runtime.Status -eq $expected) "runtime coverage preserves $fault"
}
foreach ($fault in 'ok','prefix','denied','absent','foreign','bad-description','wrong-direction','inactive','missing-v6','missing-interface','active-missing','disabled','blocked-merge','different-app','only-public','firewall-off','udp-only','53-only','wrong-alias','wrong-address') {
    $expected=if($fault -in @('ok','prefix')){'pass'}elseif($fault -in @('denied','foreign','wrong-direction','bad-description')){'unknown'}elseif($fault -eq 'absent'){'absent'}else{'review'}
    $check=Get-ProxyOnlyCoverage -AppId Demo
    Assert-CoverageTest ($check.Status -eq $expected) "$fault expected $expected, got $($check.Status) $($check.Reasons)"
}

$fault='ok'
$rules=@(Get-ProxyOnlyOwnedRules 'Demo')
Assert-CoverageTest (Test-ProxyOnlyGeneration $rules) 'complete generation may be enabled'
Assert-CoverageTest (-not (Test-ProxyOnlyGeneration @($rules[0],$rules[2]))) 'incomplete generation cannot be enabled'
Assert-CoverageTest (-not (Test-ProxyOnlyGeneration @($rules[0],$rules[1],$rules[1]))) 'duplicate family rejected'
Assert-CoverageTest (-not (Test-ProxyOnlyGeneration @($rules[0],$rules[1],$packagePlan[0]))) 'mixed generation rejected'

$old='C:\Apps\firefox.exe'
$moved='D:\Moved\firefox.exe'
$other='C:\Another\firefox.exe'
$optional='C:\Other\other.exe'
function Resolve-ProxyOnlyProgram([string]$Path) {
    if ($fault -eq 'missing') {throw 'Missing executable'}
    if ($Path -eq $old) {return @($old,$moved)}
    return $Path
}
function Get-Process($ErrorAction) {
    if ($fault -eq 'no-access') {throw 'Cannot query processes'}
    [pscustomobject]@{ProcessName='firefox'; Path=$old}
    [pscustomobject]@{ProcessName='other'; Path=$optional}
    if ($fault -eq 'unknown') {[pscustomobject]@{ProcessName='firefox'; Path=$null}}
    if ($fault -eq 'other') {[pscustomobject]@{ProcessName='firefox'; Path=$other}}
}
function Get-ProxyOnlyCoverage([string]$AppId) {
    [pscustomobject]@{Status='pass';Programs=@($old,$moved);Rules=@([pscustomobject]@{Name='firefox-test'})}
}
$runtime=Get-ProxyOnlyRuntimeCoverage -ExecutablePaths $old
Assert-CoverageTest ($runtime.Status -eq 'pass' -and $runtime.AppIds[0] -eq 'Firefox' -and
    $runtime.RuntimePaths.Count -eq 1 -and $runtime.RuleNames.Count -eq 1) 'only expected applications selected by default'
$rows=@([pscustomobject]@{AppId='Firefox';Configuration='pass';ProtectedPrograms=@($old,$moved);RuleNames=@('r4','r6')})
$argsRuntime=@{ExecutablePaths=$old;Coverage=$rows}
$runtime=Get-ProxyOnlyRuntimeCoverage @argsRuntime
Assert-CoverageTest ($runtime.Status -eq 'pass' -and $runtime.RuleNames.Count -eq 2) 'rules-only report reuse with junction target'
$fault='other'
$runtime=Get-ProxyOnlyRuntimeCoverage @argsRuntime
Assert-CoverageTest ($runtime.Status -eq 'review' -and $runtime.MissingPaths.Count -eq 1 -and $runtime.MissingPaths[0] -eq $other) 'new running executable cannot inherit old coverage'
foreach ($fault in 'unknown','missing','no-access') {
    $runtime=Get-ProxyOnlyRuntimeCoverage @argsRuntime
    Assert-CoverageTest ($runtime.Status -eq 'unknown' -and $runtime.RuntimeIncomplete) "runtime $fault prevents pass"
}
$fault='ok'
$runtime=Get-ProxyOnlyRuntimeCoverage @argsRuntime -RuntimePaths @($optional,$moved)
Assert-CoverageTest ($runtime.Status -eq 'pass' -and $runtime.RuntimePaths.Count -eq 1) 'explicit runtime list excludes unrelated applications'
$runtime=Get-ProxyOnlyRuntimeCoverage @argsRuntime -RuntimePaths @($old) -RuntimeIncomplete
Assert-CoverageTest ($runtime.Status -eq 'unknown') 'caller reports incomplete process evidence'
$runtime=Get-ProxyOnlyRuntimeCoverage -Coverage $rows
Assert-CoverageTest ($runtime.Status -eq 'unknown') 'no launch path cannot prove coverage'
$runtime=Get-ProxyOnlyRuntimeCoverage @argsRuntime -AppIds @('Other')
Assert-CoverageTest ($runtime.Status -eq 'unknown') 'different group rejected'
$runtime=Get-ProxyOnlyRuntimeCoverage @argsRuntime -AppIds @('Firefox','Other')
Assert-CoverageTest ($runtime.Status -eq 'unknown') 'missing group cannot pass'
$rows[0].ProtectedPrograms=@($old)
$runtime=Get-ProxyOnlyRuntimeCoverage @argsRuntime
Assert-CoverageTest ($runtime.Status -eq 'review' -and $runtime.MissingPaths[0] -eq $moved) 'missing junction alias not covered'
$rows[0].Configuration='absent'
$rows[0].ProtectedPrograms=@()
$runtime=Get-ProxyOnlyRuntimeCoverage @argsRuntime
Assert-CoverageTest ($runtime.Status -eq 'absent') 'absent policy distinguished from inaccessible policy'
