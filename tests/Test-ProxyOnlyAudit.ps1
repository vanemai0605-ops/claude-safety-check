# No live process, networking, firewall or event queries. Supply fixtures in memory.
$ErrorActionPreference = 'Stop'
$path = Join-Path (Split-Path $PSScriptRoot -Parent) 'claude-safety-check\scripts\Test-ProxyOnly.ps1'
$source = [IO.File]::ReadAllText($path)
$hook = ". (Join-Path "+'$PSScriptRoot'+" 'ProxyOnly.Common.ps1')"
if (-not $source.Contains($hook)) { throw 'Audit helper import changed. Check mocks before running.' }
$audit = [scriptblock]::Create($source.Replace($hook, 'function Get-AuditDevicePath { "\Device\HarddiskVolume42" }; function Test-AuditAdministrator { $false }'))
$exe = 'C:\Apps\Target.exe'
$ntPath = '\Device\HarddiskVolume42\Apps\Target.exe'
function Assert-ProxyOnlyAppId { param($AppId) if ($AppId -ne 'Demo') {throw 'Mock AppId required'} }
function Get-NetAdapter { param([switch]$Physical,$ErrorAction) [pscustomobject]@{Name='Test Adapter'; Status='Up'} }
function Get-ProxyOnlyCoverage {
    param($AppId)
    if($scenario -eq 'preinstall') { return [pscustomobject]@{Status='absent';Programs=@();Rules=@();Reasons=@()} }
    [pscustomobject]@{
        Status='pass'; Programs=@($exe); Reasons=@()
        Rules=@(
            [pscustomobject]@{Name='r4'; Kind='IPv4'; Program=$exe; Valid=$true}
            [pscustomobject]@{Name='r6'; Kind='IPv6'; Program=$exe; Valid=$true}
            [pscustomobject]@{Name='bad'; Kind='IPv4'; Program=$exe; Valid=$false}
        )
    }
}
function Test-Path { param($LiteralPath,$PathType,$ErrorAction) $LiteralPath -eq $exe }
function Get-CimInstance {
    param($ClassName,$Property,$ErrorAction)
    if ($ClassName -eq 'Win32_Service') {
        [pscustomobject]@{Name='helper-service';ProcessId=14}
        return
    }
    [pscustomobject]@{ProcessId=11;Name='Target.exe';ExecutablePath=$exe;ParentProcessId=1}
    [pscustomobject]@{ProcessId=12;Name='helper.exe';ExecutablePath='C:\Apps\helper.exe';ParentProcessId=11}
    [pscustomobject]@{ProcessId=13;Name='Target.exe';ExecutablePath='C:\New\Target.exe';ParentProcessId=1}
    [pscustomobject]@{ProcessId=14;Name='worker.exe';ExecutablePath='C:\Apps\worker.exe';ParentProcessId=12}
    [pscustomobject]@{ProcessId=111;Name='Proxy.exe';ExecutablePath='C:\Proxy.exe';ParentProcessId=2}
}
function Get-NetTCPConnection {
    param($ErrorAction)
    [pscustomobject]@{State='Established';OwningProcess=11;RemoteAddress='::ffff:127.0.0.1';RemotePort=7892}
    [pscustomobject]@{State='Established';OwningProcess=11;RemoteAddress='::1';RemotePort=7891}
    [pscustomobject]@{State='Established';OwningProcess=13;RemoteAddress='192.0.2.8';RemotePort=443}
    [pscustomobject]@{State='Listen';OwningProcess=111;LocalAddress='0.0.0.0';LocalPort=7892}
}
function Get-NetUDPEndpoint { param($ErrorAction) [pscustomobject]@{OwningProcess=11} }
function New-EventFixture {
    param($Origin='r4',$App=$ntPath,$Destination='192.0.2.8',$Direction='%%14593',$Protocol='6',$Port='443')
    $event = [pscustomobject]@{Xml="<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><EventData>
        <Data Name='FilterOrigin'>$Origin</Data><Data Name='Application'>$App</Data>
        <Data Name='Direction'>$Direction</Data><Data Name='DestAddress'>$Destination</Data>
        <Data Name='Protocol'>$Protocol</Data><Data Name='DestPort'>$Port</Data>
        </EventData></Event>"}
    Add-Member -InputObject $event -MemberType ScriptMethod -Name ToXml -Value { $this.Xml }
    $event
}
function Get-WinEvent {
    param($FilterHashtable,$MaxEvents,$ErrorAction)
    if ($FilterHashtable.Id -ne 5157 -or $FilterHashtable.LogName -ne 'Security') { throw 'Bad filter' }
    if ($scenario -eq 'denied') { throw [UnauthorizedAccessException]::new('private details') }
    if ($scenario -eq 'empty') { return }
    New-EventFixture -Origin 'r6' -Destination '2001:db8::2' -Protocol 17 -Port 53
    if ($scenario -eq 'dns-only') { return }
    New-EventFixture
    New-EventFixture -Origin 'bad'
    New-EventFixture -Origin 'someone-else'
    New-EventFixture -App '\Device\HarddiskVolume8\Apps\Target.exe'
    New-EventFixture -Direction '%%14592'
    New-EventFixture -Destination '127.8.9.1'
    New-EventFixture -Destination '::ffff:127.0.0.2'
    New-EventFixture -Destination '::1' -Origin 'r6'
    New-EventFixture -Destination 'bad-ip'
    New-EventFixture -Destination '2001:db8::1' -Origin 'r4'
    New-EventFixture -Origin ''
}
function Assert-Audit([bool]$Condition,[string]$Label) {
    if (-not $Condition) { throw "Failed: $Label" }
    "PASS $Label"
}
$scenario='mixed'
$jsonResult = & $audit -AppId Demo -ProxyPort 7892 -Json
$report = $jsonResult | ConvertFrom-Json
$blocks = $report.Blocks5157
$snapshot = $report.Snapshot
Assert-Audit ($report.HostSummary.Administrator -eq $false -and $report.HostSummary.WindowsBuild -gt 0 -and $report.HostSummary.PhysicalAdapters[0].Name -eq 'Test Adapter' -and $snapshot.ListenerProcesses[0].Name -eq 'Proxy.exe') 'preflight Windows, administrator, physical interfaces and listener ownership'
Assert-Audit ($blocks.ReadStatus -eq 'read' -and $blocks.Matched -eq 2 -and $blocks.MissingOrigin -eq 1) 'FilterOrigin, application, family, direction and loopback filters'
Assert-Audit ($blocks.Tcp443 -eq 1 -and $blocks.Dns53 -eq 1 -and $blocks.Udp -eq 1) 'port/protocol evidence stays separate'
Assert-Audit ($snapshot.Candidates.Count -eq 3 -and $snapshot.RunningServices.Count -eq 1) 'helper descendants, path drift and service hosts'
Assert-Audit ($report.RuntimeStatus -eq 'review' -and $snapshot.OtherCopies -eq 1 -and $report.Configuration -eq 'pass') 'a same-name running copy outside the rule set prevents a clean runtime result'
Assert-Audit ($snapshot.EstablishedRemote -eq 0 -and $snapshot.EstablishedLoopback -eq 2 -and $snapshot.ToProxyPort -eq 1 -and $snapshot.ListenerPids[0] -eq 111 -and $snapshot.UdpEndpoints -eq 1) 'socket attribution'
Assert-Audit ($jsonResult -notmatch '192\.0\.2|2001:db8|127\.0\.|private details') 'no addresses or error messages'
$light = & $audit -AppId Demo -RulesAndEventsOnly
Assert-Audit ($null -eq $light.Snapshot -and $null -eq $light.HostSummary -and $light.Blocks5157.Matched -eq 2 -and $light.Configuration -eq 'pass') 'dashboard skips duplicate process and adapter sampling'
Assert-Audit ($light.RuleNames.Count -eq 3 -and $light.ProtectedPrograms[0] -eq $exe -and $light.RuntimeStatus -eq 'not-read') 'dashboard can reuse the current rule generation without assuming a runtime check'
$scenario='dns-only'
$report = & $audit -AppId Demo -ExecutablePaths @($exe,'C:\New\Missing.exe')
Assert-Audit ($report.Blocks5157.Tcp443 -eq 0 -and $report.Blocks5157.Dns53 -eq 1) 'DNS blocking is not HTTPS blocking'
Assert-Audit ($report.Configuration -eq 'review' -and $report.Uncovered.Count -eq 1 -and $report.MissingOrUnreadable.Count -eq 1) 'expected path mismatch'
Assert-Audit ($report.ProtectedPrograms.Count -eq 1 -and $report.Programs.Count -eq 2) 'requested paths are not counted as protected'
$scenario='denied'
Assert-Audit ((& $audit -AppId Demo).Blocks5157.ReadStatus -eq 'access-denied') 'security log access denied'
$scenario='empty'
Assert-Audit ((& $audit -AppId Demo).Blocks5157.ReadStatus -eq 'no-events') 'no matching events'
$scenario='preinstall'
$report=& $audit -AppId Demo -ExecutablePaths $exe -ProxyPort 7892
Assert-Audit ($report.Configuration -eq 'absent' -and $report.Snapshot.ToProxyPort -eq 1 -and $report.Blocks5157.ReadStatus -eq 'no-valid-rules') 'preinstall target and proxy evidence'
$report=& $audit -AppId Demo
Assert-Audit ($report.Configuration -eq 'absent' -and $report.Snapshot.ProcessStatus -eq 'no-target') 'no installed rules or expected programs'
