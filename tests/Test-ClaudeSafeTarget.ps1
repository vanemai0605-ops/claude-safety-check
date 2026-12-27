#Requires -Version 5.1
# No real browser, desktop target, network, or close action. Keep the native
# compile check, but replace the delivery boundary before exercising the guard.
$ErrorActionPreference='Stop'
$scripts=Join-Path (Split-Path $PSScriptRoot -Parent) 'claude-safety-check\scripts'
. (Join-Path $scripts 'ClaudeSafeTarget.ps1')
function Assert-Target([bool]$Ok,[string]$Description) {
    if (-not $Ok) {throw "Failed: $Description"}
    "PASS $Description"
}
$exe='C:\Program Files\Mozilla Firefox\firefox.exe'
$dir='C:\Profiles\专用 Firefox\ClaudeSafe'
$start=[datetime]::UtcNow.AddMinutes(-3)
$ourSession=[Diagnostics.Process]::GetCurrentProcess().SessionId
$ourSid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$ownerResult=[pscustomobject]@{ReturnValue=0;Sid=$ourSid}
$lockState='locked'
$trusted=$true
$managed=$true
$testPid=9551
$procStamp=[pscustomobject]@{StartTimeUtc=$start;SessionId=$ourSession}
$url='https://ip.net.coffee/claude/'
$command='"'+$exe+'" --no-remote --profile "'+$dir+'" "'+$url+'"'
$row=[pscustomobject]@{Name='firefox.exe';ProcessId=$testPid;ExecutablePath=$exe;CommandLine=$command;CreationDate=$start;SessionId=$ourSession}
$ordinary=[pscustomobject]@{Name='firefox.exe';ProcessId=9552;ExecutablePath=$exe;CommandLine=('"'+$exe+'" --profile "C:\Profiles\daily"');CreationDate=$start;SessionId=$ourSession}
$child=[pscustomobject]@{Name='firefox.exe';ProcessId=9553;ExecutablePath=$exe;CommandLine=('"'+$exe+'" -contentproc --profile "'+$dir+'"');CreationDate=$start;SessionId=$ourSession}
$rowsUnderTest=@($ordinary,$row,$child)
$delivery=@{result='requested';count=0;to=0}
function Get-CimInstance($ClassName,$Filter,$Property,$ErrorAction) {
    if ($ClassName -ne 'Win32_Process' -or $Filter -cne "Name='firefox.exe' AND SessionId=$ourSession") {throw 'Expected a scoped query'}
    return $rowsUnderTest
}
function Invoke-CimMethod($InputObject,$MethodName,$ErrorAction) {
    if ($MethodName -ne 'GetOwnerSid' -or $InputObject.ProcessId -ne $testPid) {throw 'Wrong owner target'}
    return $ownerResult
}
function Get-ClaudeSafeProcessStamp($ProcessId) {
    if ($ProcessId -ne $testPid) {throw 'No process'}
    return $procStamp
}
function Get-ClaudeFirefoxSession($ProfilePath) {return $lockState}
function Test-ClaudeFirefoxProfilePath($ProfilePath) {return ($managed -and $ProfilePath -eq $dir)}
function Test-ClaudeFirefoxBinary($FirefoxPath) {return ($trusted -and $FirefoxPath -eq $exe)}
function Send-ClaudeSafeWindowRequest($Target) {
    $delivery.count++
    $delivery.to=$Target.ProcessId
    return $delivery.result
}
function Find-Target {Get-ClaudeSafeTarget -FirefoxPath $exe -ProfilePath $dir}

Initialize-ClaudeSafeWindows
Assert-Target ($null -ne ('ClaudeSafety.DedicatedWindows' -as [type])) 'native window filter compiles'
$specific=Find-Target
Assert-Target ($specific.ProcessId -eq $testPid -and $specific.StartTimeUtc -eq $start -and $specific.SessionId -eq $ourSession -and
    $specific.OwnerSid -eq $ourSid -and $specific.FirefoxPath -eq $exe -and $specific.ProfilePath -eq $dir) 'bind only the dedicated process alongside daily and child processes'
Assert-Target (Test-ClaudeSafeTargetAlive $specific) 'matching process creation time and session'
Assert-Target (-not (Get-ClaudeSafeTarget $exe $dir -NotBeforeUtc ($start.AddTicks(1)))) 'reject a preexisting process during explicit launch'
Assert-Target ((Get-ClaudeSafeTarget $exe $dir -NotBeforeUtc $start).ProcessId -eq $testPid) 'accept a fresh launch'
Assert-Target ((Request-ClaudeSafeClose $specific) -ceq 'requested' -and $delivery.to -eq $testPid -and $delivery.count -eq 1) 'request normal close only for bound identity'
$delivery.result='blocked'
Assert-Target ((Request-ClaudeSafeClose $specific) -ceq 'blocked' -and $delivery.count -eq 2) 'blocked request is not successful closure'
$delivery.result='pending'
Assert-Target ((Request-ClaudeSafeClose $specific) -ceq 'pending' -and $delivery.count -eq 3) 'no visible window yet is distinct from blocked delivery'
$delivery.result='other'
Assert-Target ((Request-ClaudeSafeClose $specific) -ceq 'blocked' -and $delivery.count -eq 4) 'unknown delivery result is never retried'
$delivery.result='requested'
foreach ($page in 'https://ip.net.coffee/claude','https://claude.ai/','https://claude.ai','https://claude.ai/login') {
    $row.CommandLine=$command.Replace($url,$page)
    Assert-Target ((Find-Target).ProcessId -eq $testPid) "known startup address $page"
}
$row.CommandLine=$command.Replace('"'+$url+'"',$url)
Assert-Target ((Find-Target).ProcessId -eq $testPid) 'launcher can re-quote individual arguments'
$fixtures=[ordered]@{
    other=$command.Replace($dir,'C:\Profiles\daily')
    sibling=$command.Replace($dir,$dir+'2')
    parent=$command.Replace($dir,$dir+'\..')
    duplicate=$command+' --profile "'+$dir+'"'
    flag=$command.Replace('--no-remote ','')
    extra=$command+' -private'
    spelling=$command.Replace('--profile','--profile=')
    executable=$command.Replace($exe,'C:\Other\firefox.exe')
    content=$command+' -contentproc'
    probe=$command.Replace($url,'http://127.0.0.1:8080/test.html')
    arbitrary=$command.Replace($url,'https://example.invalid/')
    lookalike=$command.Replace($url,'https://claude.ai.example.invalid/')
    empty=''
}
foreach ($case in $fixtures.Keys) {
    $row.CommandLine=$fixtures[$case]
    Assert-Target (-not (Find-Target) -and (Request-ClaudeSafeClose $specific) -eq 'unverified') "refuse $case arguments"
}
$row.CommandLine=$command
$rowsUnderTest=@($row,$row)
Assert-Target (-not (Find-Target)) 'duplicate exact main processes'
$rowsUnderTest=@($ordinary,$child)
Assert-Target (-not (Find-Target)) 'never substitute ordinary browser'
$rowsUnderTest=@($row)
$row.ExecutablePath='C:\Other\firefox.exe'
Assert-Target (-not (Find-Target)) 'mismatched process path'
$row.ExecutablePath=$exe
$row.SessionId=$ourSession+1
Assert-Target (-not (Find-Target)) 'foreign session'
$row.SessionId=$ourSession
$ownerResult.Sid='S-1-5-18-1'
Assert-Target ((Request-ClaudeSafeClose $specific) -eq 'unverified') 'foreign SID'
$ownerResult.Sid=$ourSid
$ownerResult.ReturnValue=2
Assert-Target (-not (Find-Target)) 'unreadable SID'
$ownerResult.ReturnValue=0
$row.CreationDate=$start.AddSeconds(-1)
Assert-Target (-not (Find-Target)) 'stale CIM row'
$row.CreationDate=$start
$procStamp.StartTimeUtc=$start.AddTicks(1)
Assert-Target (-not (Test-ClaudeSafeTargetAlive $specific) -and (Request-ClaudeSafeClose $specific) -eq 'gone') 'reused PID is never closed'
$procStamp.StartTimeUtc=$start
$trusted=$false
Assert-Target ((Request-ClaudeSafeClose $specific) -eq 'unverified') 'recheck signature'
$trusted=$true
$managed=$false
Assert-Target ((Request-ClaudeSafeClose $specific) -eq 'unverified') 'recheck profile'
$managed=$true
$lockState='other'
Assert-Target ((Request-ClaudeSafeClose $specific) -eq 'unverified') 'stale profile lock'
Assert-Target ((Request-ClaudeSafeClose $null) -eq 'unverified' -and $delivery.count -eq 4) 'no other window calls'
