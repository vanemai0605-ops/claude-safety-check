#Requires -Version 5.1
$ErrorActionPreference='Stop'
$root=Join-Path $PSScriptRoot '..\claude-safety-check\scripts'
foreach($scriptName in 'Collector.Common','ClaudeSafetyState','Recheck'){. (Join-Path $root "$scriptName.ps1")}
function Assert-Recheck($Value,$Label){
    if(-not $Value){throw "FAIL $Label"}
    "PASS $Label"
}
foreach($id in 'external-link-test','public-egress'){
    Assert-Recheck ((Get-ClaudeConfirmationLifetime @{id=$id}) -eq 86400) "24h limit $id"
}
Assert-Recheck ((Get-ClaudeConfirmationLifetime @{id='upstream-loss-test'}) -eq [long]::MaxValue) 'historical outage test stays bound to its environment'
$addresses=@(@{IPAddress='::1'},@{IPAddress='fe80::1'},@{IPAddress='fc00::7'},@{IPAddress='192.0.2.1'},@{IPAddress='2001:db8::1'})
$routes=@([pscustomobject]@{DestinationPrefix='::/0'},[pscustomobject]@{DestinationPrefix='0.0.0.0/0'})
$v=Get-ClaudeIpv6State $addresses $routes $true $true
Assert-Recheck ($v.Status -eq 'info' -and $v.Evidence[0] -match '1 个.*1 条') 'global range counted once'
Assert-Recheck (($v|ConvertTo-Json) -notmatch 'fe80|db8|192\.0') 'no local address in result'
$v=Get-ClaudeIpv6State $addresses @() $true $true
Assert-Recheck ($v.Status -eq 'info' -and $v.Summary -match '没有 IPv6 默认路由') 'no local route does not guarantee proxy result'
Assert-Recheck ((Get-ClaudeIpv6State @() $routes $true $true).Status -eq 'info') 'route alone not a pass'
Assert-Recheck ((Get-ClaudeIpv6State $addresses $routes $true $false).Status -eq 'unknown') 'unreadable route'
Assert-Recheck ((Get-ClaudeIpv6State @(@{IPAddress='oops'}) $routes $true $true).Status -eq 'unknown') 'bad address'
$script:baseline=$null
$script:writes=0
function Get-ClaudeAuditPath([string]$Name){if($Name -ne 'update-baseline.json'){throw 'unexpected file'};return 'mock'}
function Read-ClaudeBoundRecord($Path){return $script:baseline}
function Write-ClaudePrivateState($Path,$Data){$script:baseline=$Data | ConvertTo-Json -Depth 4 | ConvertFrom-Json;$script:writes++}
$parameters=@{FirefoxStamp='a'*64;CoreStamp='b'*64;ClientStamp='c'*64;WindowsStamp='d'*64}
$first=Get-ClaudeVersionSnapshot @parameters
Assert-Recheck ($first.Status -eq 'info' -and $first.Binding -match '^[0-9a-f]{64}$' -and $script:writes -eq 1) 'initial record'
$next=Get-ClaudeVersionSnapshot @parameters
Assert-Recheck ($next.Binding -eq $first.Binding -and $script:writes -eq 1 -and $next.Summary -match '未见') 'no re-write on refresh'
foreach($pair in @(@('CoreStamp','DigiLink 核心'),@('FirefoxStamp','Firefox'),@('ClientStamp','DigiLink'),@('WindowsStamp','Windows'))){
    $name=$pair[0]
    $parameters[$name]='e'*64
    $prev=$next
    $next=Get-ClaudeVersionSnapshot @parameters
    Assert-Recheck ($next.Status -eq 'info' -and $next.Binding -ne $prev.Binding -and $next.Summary.Contains($pair[1])) "$name changed"
}
$next=Get-ClaudeVersionSnapshot @parameters
Assert-Recheck ($next.Summary.Contains('Windows') -and $next.Summary.Contains('Firefox') -and $script:writes -eq 5) 'notice persists across refresh'
$script:baseline.changed.windows=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()-86400
Assert-Recheck ((Get-ClaudeVersionSnapshot @parameters).Summary -notmatch 'Windows') 'notice expires individually'
$parameters.CoreStamp='f'*64
Assert-Recheck ((Get-ClaudeVersionSnapshot @parameters -ReadOnly).Status -eq 'info' -and $script:writes -eq 5) 'custom config does not replace baseline'
$script:baseline.stamps.core='untrusted'
$invalid=Get-ClaudeVersionSnapshot @parameters
Assert-Recheck ($invalid.Status -eq 'unknown' -and $script:writes -eq 5 -and $invalid.Summary -notmatch 'untrusted') 'invalid state is never trusted or echoed'
$parameters.CoreStamp=''
$incomplete=Get-ClaudeVersionSnapshot @parameters
Assert-Recheck ($incomplete.Status -eq 'unknown' -and -not $incomplete.Binding -and $script:writes -eq 5) 'incomplete update data'
