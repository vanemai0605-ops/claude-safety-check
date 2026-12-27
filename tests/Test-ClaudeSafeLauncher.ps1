#Requires -Version 5.1
# Run the actual entry point with empty imports and local test doubles. No
# desktop shortcut, Firefox, network, firewall or live session lock is touched.
$ErrorActionPreference='Stop'
$scripts=Join-Path (Split-Path $PSScriptRoot -Parent) 'claude-safety-check\scripts'
# Windows PowerShell cannot classify the origin of scripts when sandbox
# temporary paths contain a #. Keep this isolated fixture beside the test.
$fixture=Join-Path $PSScriptRoot ('ClaudeLauncher-'+[guid]::NewGuid().ToString('N'))
$temp=Join-Path $fixture 'scripts'
$assets=Join-Path $fixture 'assets'
$pages=Join-Path $assets 'firefox'
$localPage=Join-Path $pages 'check.html'
$launcher=Join-Path $temp 'Open-ClaudeSafe.ps1'
$modules=@('FirefoxGuard','ProxyOnly.Common','ClaudeSafeWatch','ClaudeSafetyState',
    'EnvironmentAudit','ClaudeSafeListener','ClaudeSafeTarget','ClaudeSafeHeartbeat')

function Assert-LaunchCase([bool]$Ok,[string]$Name) {
    if(-not $Ok){throw "Failed: $Name"}
    "PASS $Name"
}
function New-LaunchFixture {
    $script:sim=@{
        mode='on'; session='idle'; policy='pass'; windows='pass'; port='ready'
        lockedByTest=$false; owns=$false; attempts=0; releases=0; disposed=0
        ElapsedMilliseconds=0; lockAt=400; targetAt=600; lostAt=-1; baseline=$true
        opens=0; probes=0; routes=0; starts=0; closed=0; takenEarly=$false
    }
}
function Get-ClaudeFirefoxShortcutStatus {
    return [pscustomobject]@{Valid=$true;FirefoxPath='C:\mock\firefox.exe';ProfilePath='C:\mock\ClaudeSafe';DigiLinkPath=''}
}
function Resolve-ClaudeLocalPath($Path){return $Path}
function Get-ClaudeLaunchCheck {
    param($FirefoxPath,$ProfilePath,$DigiLinkPath,[switch]$RequireFirewall,[switch]$LocalCheck)
    return [pscustomobject]@{Status=if($LocalCheck){'local'}else{'pass'};Reason='base'
        Firewall=$sim.policy;Proxy='pass';Port=7892;Session=$sim.session;StartPage='https://ip.net.coffee/claude/'}
}
function Get-ClaudeFirefoxSession($ProfilePath) {
    if($sim.opens -gt 0 -and $sim.ElapsedMilliseconds -ge $sim.lockAt){return 'locked'}
    return $sim.session
}
function New-ClaudeSafeSessionLock {
    $mock=[pscustomobject]@{}
    $mock|Add-Member ScriptMethod WaitOne {
        $sim.attempts++
        $sim.owns=-not $sim.lockedByTest
        return $sim.owns
    }
    $mock|Add-Member ScriptMethod ReleaseMutex {
        if(-not $sim.owns){throw 'Tried to release a foreign lock'}
        if($sim.opens -and $sim.ElapsedMilliseconds -lt $sim.lockAt){$sim.takenEarly=$true}
        $sim.owns=$false
        $sim.releases++
    }
    $mock|Add-Member ScriptMethod Dispose {$sim.disposed++}
    return $mock
}
function Get-ClaudeWatchMode {return $sim.mode}
function Initialize-ClaudeSafeWindows {}
function Initialize-ClaudeLinkNative {}
function Get-ClaudeWatchRoute($Entry,$Launch) {
    $sim.routes++
    if($Launch.Firewall -ne 'pass' -or $sim.windows -ne 'pass' -or $sim.port -ne 'ready'){throw 'route unavailable'}
    return @{Port=7892}
}
function New-ClaudeWatchWorker($Route) {
    $sim.probes++
    $mock=[pscustomobject]@{}
    $mock|Add-Member ScriptMethod Dispose {}
    return $mock
}
function Test-ClaudeWatchBaseline($Worker){return $sim.baseline}
function Test-ClaudeSafeListener($Port) {
    if($sim.ElapsedMilliseconds -eq $sim.lostAt){return 'lost'}
    return $sim.port
}
function Start-Process($FilePath,$ArgumentList,$WorkingDirectory,$WindowStyle) {
    if(-not $sim.owns -or $FilePath -ne 'C:\mock\firefox.exe'){throw 'Unprotected launch'}
    $sim.opens++
}
function New-ClaudeWatchClock {return $sim}
function Start-Sleep($Milliseconds){$sim.ElapsedMilliseconds+=$Milliseconds}
function Get-ClaudeSafeTarget($FirefoxPath,$ProfilePath,$NotBeforeUtc) {
    if($sim.ElapsedMilliseconds -ge $sim.targetAt){return [pscustomobject]@{ProcessId=456}}
}
function Start-ClaudeWatchLoop($Target,$Route,$Worker) {
    if(-not $sim.owns -or $Target.ProcessId -ne 456){throw 'No dedicated target'}
    $sim.starts++
}
function Write-ClaudeWatchStatus($Target,$Phase){}
function Invoke-ClaudeWatchClose($Target,$Cause) {
    if(-not $sim.owns -or $Target.ProcessId -ne 456 -or $Cause -ne 'local'){throw 'Unbound close'}
    $sim.closed++
}
try{
    $null=[IO.Directory]::CreateDirectory($temp)
    $null=[IO.Directory]::CreateDirectory($pages)
    [IO.File]::WriteAllText($localPage,'')
    [IO.File]::Copy((Join-Path $scripts 'Open-ClaudeSafe.ps1'),$launcher)
    foreach($module in $modules){[IO.File]::WriteAllText((Join-Path $temp "$module.ps1"),'')}
    foreach($case in 'on','off','local'){
        New-LaunchFixture
        if($case -eq 'off'){$sim.mode='off'}
        $sim.lockedByTest=$true
        $localOnly=$case -eq 'local'
        $report=& $launcher -CheckOnly -DesktopEntry -LocalCheck:$localOnly
        $expected=if($localOnly){'local'}else{'pass'}
        if($report.Status -ne $expected){throw "Unexpected $case preflight result: $($report.Reason)"}
        Assert-LaunchCase ($report.Status -eq $expected -and $sim.attempts -eq 0 -and
            $sim.probes -eq 0 -and $sim.opens -eq 0) "$case preflight works while test owns mutex without probe"
        if($case -eq 'on'){
            Assert-LaunchCase ($sim.routes -eq 1 -and $report.Reason -match '未联网') 'offline preflight verifies local prerequisites only'
        }
        $blocked=$false
        try{& $launcher -LocalCheck:$localOnly}catch{$blocked=$_.Exception.Message -match '断线实测'}
        Assert-LaunchCase ($blocked -and $sim.opens -eq 0 -and $sim.probes -eq 0 -and $sim.disposed -eq 1 -and
            $sim.releases -eq 0) "$case cannot launch while disconnect test owns mutex"
        $sim.lockedByTest=$false
        & $launcher -LocalCheck:$localOnly
        Assert-LaunchCase ($sim.opens -eq 1 -and $sim.starts -eq [int]($case -eq 'on') -and
            $sim.releases -eq 1 -and -not $sim.takenEarly -and -not $sim.owns) "$case retains lock through profile acquisition"
    }
    foreach($field in 'mode','policy','windows','port'){
        New-LaunchFixture
        $sim[$field]='invalid'
        $report=& $launcher -CheckOnly -DesktopEntry
        $blocked=$false
        try{& $launcher}catch{$blocked=$true}
        Assert-LaunchCase ($report.Status -ne 'pass' -and $blocked -and $sim.probes -eq 0 -and
            $sim.opens -eq 0 -and $sim.releases -eq 1) "offline and actual launch both reject invalid $field"
    }
    New-LaunchFixture
    $sim.session='locked';$sim.targetAt=0
    $report=& $launcher -CheckOnly -DesktopEntry
    Assert-LaunchCase ($report.Status -eq 'review' -and $report.Session -eq 'locked' -and
        $sim.attempts -eq 0 -and $sim.opens -eq 0) 'busy profile does not pass a new launch check'
    $report=& $launcher -CheckOnly -WatchExisting -DesktopEntry
    Assert-LaunchCase ($report.Status -eq 'pass' -and $sim.attempts -eq 0 -and
        $sim.probes -eq 0 -and $sim.opens -eq 0) 'existing target check is explicitly scoped and offline'
    New-LaunchFixture
    $sim.mode='off';$sim.policy='absent'
    Assert-LaunchCase ((& $launcher -CheckOnly).Status -eq 'pass' -and $sim.routes -eq 0) 'without watch, optional policy remains optional'
    New-LaunchFixture
    $sim.baseline=$false
    $blocked=$false
    try{& $launcher}catch{$blocked=$true}
    Assert-LaunchCase ($blocked -and $sim.probes -eq 1 -and $sim.opens -eq 0 -and $sim.releases -eq 1) 'failed baseline never opens Firefox'
    New-LaunchFixture
    $sim.lostAt=200
    & $launcher
    Assert-LaunchCase ($sim.opens -eq 1 -and $sim.closed -eq 1 -and $sim.starts -eq 0 -and
        $sim.ElapsedMilliseconds -eq $sim.targetAt) 'loss before target identity is remembered even after local recovery'
}finally{
    foreach($module in $modules){[IO.File]::Delete((Join-Path $temp "$module.ps1"))}
    [IO.File]::Delete($launcher)
    [IO.File]::Delete($localPage)
    foreach($folder in $temp,$pages,$assets,$fixture){
        if([IO.Directory]::Exists($folder)){[IO.Directory]::Delete($folder)}
    }
}
