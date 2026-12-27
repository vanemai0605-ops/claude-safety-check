#Requires -Version 5.1
# Offline integration. No process is started, signalled or closed. The status
# fixture uses this test shell's PID only and is stored in a temporary folder.
$ErrorActionPreference='Stop'
$dir=Join-Path (Split-Path $PSScriptRoot -Parent) 'claude-safety-check\scripts'
. (Join-Path $dir 'ClaudeSafetyState.ps1')
. (Join-Path $dir 'ClaudeSafeWatch.ps1')
function Assert-Watch([bool]$Ok,[string]$Case) {
    if(-not $Ok){throw "Watch test failed: $Case"}
    "PASS $Case"
}
$temp=Join-Path ([IO.Path]::GetTempPath()) ("Watch-"+[guid]::NewGuid().ToString('N'))
function Get-ClaudeWatchFile($Name){return (Join-Path $temp "$Name.json")}
$mockTarget=[pscustomobject]@{ProcessId=501;StartTimeUtc=[datetime]::UtcNow;ProfilePath='test'}
$entry=[pscustomobject]@{Valid=$true}
function Get-ClaudeSafeTarget {return $mockTarget}
try{
    Assert-Watch ((Get-ClaudeWatchMode) -eq 'off') 'new installations opt out'
    Set-ClaudeWatchMode $true
    Assert-Watch ((Get-ClaudeWatchMode) -eq 'on') 'enabled on disk'
    Assert-Watch ((Get-ClaudeWatchAudit $entry 'info').Status -eq 'info') 'idle is not an automatic pass'
    Assert-Watch ((Get-ClaudeWatchAudit $entry 'pass').Status -eq 'unknown') 'no monitor evidence'
    Write-ClaudeWatchStatus $mockTarget watching
    $verified=Get-ClaudeWatchAudit $entry 'pass'
    Assert-Watch ($verified.Status -eq 'pass' -and $verified.Proof.phase -eq 'watching' -and
        $verified.Proof.browser -eq $mockTarget.ProcessId -and $verified.Proof.watcher -eq $PID) 'current proof bound to this monitor and browser'
    $mockTarget.ProcessId++
    $mismatch=Get-ClaudeWatchAudit $entry 'pass'
    Assert-Watch ($mismatch.Status -eq 'unknown' -and $null -eq $mismatch.Proof) 'different Firefox cannot inherit evidence'
    $mockTarget.ProcessId--
    $state=Read-ClaudeWatchFile status
    $state.utc-=30
    Write-ClaudePrivateState (Get-ClaudeWatchFile status) $state
    Assert-Watch ((Get-ClaudeWatchAudit $entry 'pass').Status -eq 'unknown') 'stale status'
    Write-ClaudeWatchStatus $mockTarget waiting
    Assert-Watch ((Get-ClaudeWatchAudit $entry 'pass').Status -eq 'unknown') 'pending upstream'
    Write-ClaudeWatchStatus $mockTarget closing
    Assert-Watch ((Get-ClaudeWatchAudit $entry 'pass').Status -eq 'review') 'closing not green'
    Write-ClaudeWatchStatus $mockTarget watching
    $bad=Read-ClaudeWatchFile status
    $bad.browser=$true
    Write-ClaudePrivateState (Get-ClaudeWatchFile status) $bad
    Assert-Watch ((Get-ClaudeWatchAudit $entry 'pass').Status -eq 'unknown') 'malformed identity is rejected'
    Write-ClaudeWatchStatus $mockTarget watching
    Set-ClaudeWatchMode $false
    Assert-Watch ((Get-ClaudeWatchMode) -eq 'off') 'disabled on disk'
    $inactive=Get-ClaudeWatchAudit $entry 'pass'
    Assert-Watch ($inactive.Status -eq 'unknown' -and $null -eq $inactive.Proof) 'disabled while running cannot inherit proof'
    Assert-Watch ((Get-ClaudeWatchAudit $entry 'info').Status -eq 'info') 'disabled while idle is informational'
    Write-ClaudePrivateState (Get-ClaudeWatchFile settings) @{schema=1;enabled='true'}
    Assert-Watch ((Get-ClaudeWatchMode) -eq 'invalid') 'non-boolean setting never enables monitoring'
}finally{
    foreach($name in 'settings','status'){[IO.File]::Delete((Get-ClaudeWatchFile $name))}
    if([IO.Directory]::Exists($temp)){[IO.Directory]::Delete($temp)}
}

function New-ClaudeWatchClock {return $sim}
function Start-Sleep([int]$Milliseconds){$sim.ElapsedMilliseconds+=$Milliseconds}
function Get-ClaudeWatchMode {if($sim.ElapsedMilliseconds -ge $sim.disableAt){return 'off'};return 'on'}
function Get-ClaudeFirefoxSession {return $sim.session}
function Test-ClaudeSafeTargetAlive($Target){return $sim.ElapsedMilliseconds -lt $sim.end}
function Test-ClaudeSafeListener {
    if($sim.ElapsedMilliseconds -ge $sim.dropAt){return 'lost'}
    if($sim.unreadable){return 'unknown'}
    return 'ready'
}
function Write-ClaudeWatchStatus($Target,$Phase){if($sim.noWrite){throw 'locked'};$sim.state=$Phase}
function Start-ClaudeWatchWarning {$sim.warned++}
function Request-ClaudeSafeClose($Target){
    if($Target -ne $mockTarget){throw 'Unexpected target'}
    $sim.closeAt=$sim.ElapsedMilliseconds
    $sim.calls++
    if($sim.ElapsedMilliseconds -lt $sim.visibleAt){return 'pending'}
    return $sim.result
}
function Show-ClaudeWatchNotice([string]$Text){$sim.notice=$Text}
function Receive-ClaudeWatchHeartbeat($Worker,$Pending) {
    $index=$sim.read++
    if($index -lt $sim.replies.Count){return $sim.replies[$index]}
    return 'reachable'
}
function New-WatchFixture {
    $script:sim=@{ElapsedMilliseconds=0;dropAt=99999;disableAt=99999;end=33000;result='requested';visibleAt=0
        replies=@();calls=0;read=0;starts=0;delayed=$false;unreadable=$false;notice='';session='idle';warned=0}
}
$fakeWorker=[pscustomobject]@{}
$fakeWorker|Add-Member ScriptMethod BeginInvoke {$sim.starts++;return [pscustomobject]@{IsCompleted=(-not $sim.delayed)}}
function Invoke-WatchFixture {Start-ClaudeWatchLoop $mockTarget @{Port=7892} $fakeWorker}
New-WatchFixture
$sim.dropAt=100
Invoke-WatchFixture
Assert-Watch ($sim.calls -eq 1 -and $sim.closeAt -lt 1100 -and $sim.starts -eq 0) 'port lost before first heartbeat'
Assert-Watch ($sim.notice -match '未确认') 'unsaved dialog not reported as closed'
New-WatchFixture
$sim.dropAt=0;$sim.visibleAt=700;$sim.end=1000
Invoke-WatchFixture
Assert-Watch ($sim.calls -eq 4 -and $sim.closeAt -eq 750 -and $sim.notice -match '已关闭本次') 'startup loss before first window retries until visible'
New-WatchFixture
$sim.dropAt=0;$sim.visibleAt=99999
Invoke-WatchFixture
Assert-Watch ($sim.calls -gt 1 -and $sim.closeAt -eq 10000 -and $sim.notice -match '手动关闭') 'no window retry is bounded'
New-WatchFixture
$sim.dropAt=0;$sim.visibleAt=700;$sim.result='blocked'
Invoke-WatchFixture
Assert-Watch ($sim.calls -eq 4 -and $sim.closeAt -eq 750 -and $sim.notice -match '手动关闭') 'blocked or partial delivery is not repeated'
New-WatchFixture
$sim.dropAt=0;$sim.visibleAt=700;$sim.disableAt=500
Invoke-WatchFixture
Assert-Watch ($sim.calls -eq 2 -and $sim.closeAt -eq 250 -and -not $sim.notice) 'opt-out cancels pending requests'
New-WatchFixture
$sim.dropAt=0;$sim.visibleAt=500;$sim.result='unverified'
Invoke-WatchFixture
Assert-Watch ($sim.calls -eq 3 -and $sim.closeAt -eq 500 -and $sim.notice -match '手动关闭') 'changed identity stops startup retries'
New-WatchFixture
$sim.delayed=$true;$sim.dropAt=5800
Invoke-WatchFixture
Assert-Watch ($sim.starts -eq 1 -and $sim.closeAt -lt 6900) 'pending HTTPS cannot block port monitoring'
New-WatchFixture
$sim.replies=@('failed','failed','failed')
Invoke-WatchFixture
Assert-Watch ($sim.calls -eq 1 -and $sim.read -eq 3 -and $sim.closeAt -lt 18000 -and $sim.notice -match 'Cloudflare') 'three consecutive upstream failures'
foreach($interrupt in 'reachable','unknown'){
    New-WatchFixture
    $sim.replies=@('failed','failed',$interrupt,'failed','failed')
    Invoke-WatchFixture
    Assert-Watch ($sim.calls -eq 0 -and $sim.read -ge 5) "failure count reset by $interrupt"
}
New-WatchFixture
$sim.disableAt=1000;$sim.dropAt=1050
Invoke-WatchFixture
Assert-Watch ($sim.calls -eq 0 -and $sim.starts -eq 0) 'opt-out stops monitoring'
New-WatchFixture
$sim.end=3000
Invoke-WatchFixture
Assert-Watch ($sim.calls -eq 0 -and $sim.starts -eq 0) 'normal browser exit stops monitoring'
New-WatchFixture
$sim.unreadable=$true
Invoke-WatchFixture
Assert-Watch ($sim.warned -eq 1 -and $sim.starts -eq 0 -and $sim.calls -eq 0) 'unreadable listener is not observed port loss'
New-WatchFixture
$sim.result='unverified';$sim.dropAt=1
Invoke-WatchFixture
Assert-Watch ($sim.calls -eq 1 -and $sim.notice -match '手动关闭') 'identity ambiguity leads to a manual warning'
New-WatchFixture
$sim.replies=@('unknown','unknown','unknown')
Invoke-WatchFixture
Assert-Watch ($sim.warned -eq 1 -and $sim.calls -eq 0 -and $sim.state -eq 'watching') 'inconclusive traffic warns once then recovers'
New-WatchFixture
$sim.result='gone';$sim.session='locked';$sim.dropAt=1
Invoke-WatchFixture
Assert-Watch ($sim.notice -match '手动关闭') 'uncertain process with locked profile'
New-WatchFixture
$sim.delayed=$true;$sim.dropAt=20000
Invoke-WatchFixture
Assert-Watch ($sim.warned -eq 1 -and $sim.calls -eq 1) 'stalled worker cannot disable local monitoring'
New-WatchFixture
$sim.noWrite=$true;$sim.dropAt=12500
Invoke-WatchFixture
Assert-Watch ($sim.warned -eq 1 -and $sim.calls -eq 1) 'disk fault cannot disable local monitoring'
New-WatchFixture
$sim.dropAt=1;$sim.end=1400
Invoke-WatchFixture
Assert-Watch ($sim.calls -eq 1 -and $sim.notice -match '已关闭本次') 'positive exit observation'

$source=[IO.File]::ReadAllText((Join-Path $dir 'Open-ClaudeSafe.ps1'))
Assert-Watch ($source.IndexOf('Get-ClaudeWatchRoute') -gt 0 -and
    $source.IndexOf('Get-ClaudeWatchRoute') -lt $source.IndexOf('New-ClaudeWatchWorker') -and
    $source.IndexOf('Test-ClaudeWatchBaseline') -lt $source.IndexOf('Start-Process')) 'preflight before browser'
Assert-Watch ($source -match '\$mode=if\(\$LocalCheck\)' -and $source -match 'if\(-not \$WatchExisting\)') 'local check and attach are separate'
Assert-Watch ($source -notmatch 'Stop-Process|\.Kill\(|taskkill|Restart-') 'no force, no restart'
