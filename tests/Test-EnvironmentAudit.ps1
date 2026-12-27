#Requires -Version 5.1
# Synthetic data only. No service calls, external programs, files or connections.
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path $PSScriptRoot -Parent) 'claude-safety-check\scripts\EnvironmentAudit.ps1')
function Assert-EnvironmentResult {
    param($Result,[string]$Expected,[string]$Label)
    if ($Result -isnot [hashtable] -or $Result.Status -cne $Expected -or
        -not $Result.Summary -or $Result.Evidence -isnot [array] -or -not $Result.Evidence.Count -or
        ($Result | ConvertTo-Json -Compress) -match 'fixturePrivate|example\.invalid|\\Users\\') {
        throw "Failed $Label (expected $Expected, got $($Result.Status))"
    }
    "PASS $Label"
}

# Only accept the service and effective store requested by the collector.
function Get-Service {
    [CmdletBinding()]param([string]$Name)
    if($Name -eq 'W32Time'){return $script:timeService}
    if ($Name -ne 'MpsSvc' -or $script:service -eq 'throw') {throw 'fixturePrivate'}
    if ($script:service) {[pscustomobject]@{Name=$Name;Status=$script:service}}
}
function Get-NetFirewallProfile {
    [CmdletBinding()]param([string]$PolicyStore)
    if ($PolicyStore -ne 'ActiveStore' -or $script:profileError) {throw 'fixturePrivate'}
    $script:profiles
}
function Get-NetRoute {
    [CmdletBinding()]param([string]$PolicyStore)
    $script:routeReads++
    if($PolicyStore -ne 'ActiveStore' -or $script:routeError){throw 'fixturePrivate'}
    $script:routes
}
function Get-NetConnectionProfile {
    [CmdletBinding()]param()
    if($script:networkError){throw 'fixturePrivate'}
    $script:networks
}
$script:service='Running'
$script:profileError=$false
$script:routeReads=0
$script:profiles=@('Private','Domain','Public' | ForEach-Object {[pscustomobject]@{Name=$_;Enabled=$true;DisabledInterfaceAliases=$null}})
$script:profiles[1].DisabledInterfaceAliases=[string[]]@()
$script:profiles[2].DisabledInterfaceAliases=[string[]]@('NotConfigured')
Assert-EnvironmentResult (Get-ClaudeFirewallState) pass 'running service and three effective profiles'
if($script:routeReads){throw 'Unnecessary route queries without exclusions'}
$script:profiles[0].PSObject.Properties.Remove('DisabledInterfaceAliases')
Assert-EnvironmentResult (Get-ClaudeFirewallState) unknown 'missing interface policy field'
$script:profiles[0] | Add-Member ScriptProperty DisabledInterfaceAliases {throw 'fixturePrivate'}
Assert-EnvironmentResult (Get-ClaudeFirewallState) unknown 'exception reading interface policy is not an empty list'
$script:profiles[0].PSObject.Properties.Remove('DisabledInterfaceAliases')
$script:profiles[0] | Add-Member -NotePropertyName DisabledInterfaceAliases -NotePropertyValue $null
foreach($bad in @(123,' ',@('NotConfigured','Other'),'Wi-*',@('bad',$null))){
    $script:profiles[0].DisabledInterfaceAliases=$bad
    Assert-EnvironmentResult (Get-ClaudeFirewallState) unknown 'invalid interface policy is not clear'
}
$script:routeError=$false
$script:networkError=$false
$script:routes=@([pscustomobject]@{DestinationPrefix='0.0.0.0/0';InterfaceIndex=8;InterfaceAlias='fixturePrivate';State='Alive'})
$script:networks=@([pscustomobject]@{InterfaceIndex=8;InterfaceAlias='fixturePrivate';NetworkCategory='Private'})
$script:profiles[0].DisabledInterfaceAliases=[string[]]@('Old','FixturePrivate')
Assert-EnvironmentResult (Get-ClaudeFirewallState) risk 'IPv4 default route is excluded from active private profile'
$script:routes[0].DestinationPrefix='::/0'
Assert-EnvironmentResult (Get-ClaudeFirewallState) risk 'IPv6 default route is excluded'
$script:networks[0].NetworkCategory='DomainAuthenticated'
Assert-EnvironmentResult (Get-ClaudeFirewallState) unknown 'exclusion on another category is not proof of active bypass'
$script:profiles[1].DisabledInterfaceAliases='fixturePrivate'
Assert-EnvironmentResult (Get-ClaudeFirewallState) risk 'domain-authenticated connection mapped to Domain'
$script:profiles[1].DisabledInterfaceAliases='fixturePrivate 2'
Assert-EnvironmentResult (Get-ClaudeFirewallState) unknown 'different alias is not a match'
$script:networks[0].NetworkCategory='Private'
$script:networks[0].InterfaceIndex=4
Assert-EnvironmentResult (Get-ClaudeFirewallState) unknown 'adapter index mismatch'
$script:networks[0].InterfaceIndex=8
$script:networks[0].InterfaceAlias='Other'
Assert-EnvironmentResult (Get-ClaudeFirewallState) unknown 'renamed connection while checking'
$script:networks[0].InterfaceAlias='fixturePrivate'
$script:routes[0].State='Dead'
Assert-EnvironmentResult (Get-ClaudeFirewallState) unknown 'dead route cannot prove active exclusion'
$script:routes[0].State='Alive'
$script:routes[0].DestinationPrefix='::/1'
Assert-EnvironmentResult (Get-ClaudeFirewallState) unknown 'possible split routes cannot be treated as clear'
$script:routes[0].DestinationPrefix='::/0'
$script:networkError=$true
Assert-EnvironmentResult (Get-ClaudeFirewallState) unknown 'network category unavailable'
$script:networkError=$false
$script:routeError=$true
Assert-EnvironmentResult (Get-ClaudeFirewallState) unknown 'route lookup unavailable'
$script:profiles[0].Enabled=$false
Assert-EnvironmentResult (Get-ClaudeFirewallState) risk 'disabled profile outranks uncertain exclusion'
$script:routeError=$false
$script:profiles[0].Enabled=$true
$script:routes=@()
Assert-EnvironmentResult (Get-ClaudeFirewallState) unknown 'no default route with exclusions'
$script:profiles[0].DisabledInterfaceAliases=$null
$script:profiles[1].DisabledInterfaceAliases=$null
$script:profiles[0].Enabled='False'
Assert-EnvironmentResult (Get-ClaudeFirewallState) risk 'disabled private profile'
$script:profiles[0].Enabled='NotConfigured'
Assert-EnvironmentResult (Get-ClaudeFirewallState) unknown 'unspecified profile'
$script:profiles[0].Enabled='True'
$script:profiles[2].Name='Private'
Assert-EnvironmentResult (Get-ClaudeFirewallState) unknown 'duplicate name cannot replace public profile'
$script:profiles[2].Name='Public'
$script:service='Paused'
Assert-EnvironmentResult (Get-ClaudeFirewallState) risk 'paused firewall service'
$script:service='throw'
Assert-EnvironmentResult (Get-ClaudeFirewallState) unknown 'unreadable service'
$script:service='Running'
$script:profileError=$true
Assert-EnvironmentResult (Get-ClaudeFirewallState) unknown 'unreadable profile store'
$script:service='Stopped'
Assert-EnvironmentResult (Get-ClaudeFirewallState) risk 'known service failure with unreadable policy'
$script:profileError=$false
$script:profiles=$script:profiles[0..1]
$script:service='Running'
Assert-EnvironmentResult (Get-ClaudeFirewallState) unknown 'missing public profile'

function Get-ClaudeTimeStatusText {
    if($script:clock -eq 'throw'){throw 'fixturePrivate'}
    $script:clock
}
$thread=[Threading.Thread]::CurrentThread
$original=$thread.CurrentCulture
try {
    $thread.CurrentCulture=[Globalization.CultureInfo]::GetCultureInfo('en-US')
    $now=[datetime]::Now.Date.AddDays(-2).AddHours(14)
    $date=$now.ToString('M/d/yyyy h:mm:ss tt',$thread.CurrentCulture)
    $ok=@"
Leap Indicator: 0(no warning)
Stratum: 3 (secondary reference - syncd by (S)NTP)
Last Successful Sync Time: $date
Source: fixturePrivate.example.invalid,0x9
Last Sync Error: 0 (no error)
Time since Last Good Sync Time: 172800s
"@
    $script:clock=$ok
    Assert-EnvironmentResult (Get-ClaudeClockState) pass 'en-US recent sync and no source leakage'
    $script:clock=$ok.Replace('0(no warning)','3(not synchronized)')
    Assert-EnvironmentResult (Get-ClaudeClockState) review 'unsynchronized indicator'
    $script:clock=$ok.Replace('Stratum: 3','Stratum: 0')
    Assert-EnvironmentResult (Get-ClaudeClockState) review 'invalid stratum'
    $script:clock=$ok.Replace('0 (no error)','0x80000001 (fixturePrivate)')
    Assert-EnvironmentResult (Get-ClaudeClockState) review 'error after last good sync'
    $script:clock=$ok.Replace('0 (no error)','fixturePrivate')
    Assert-EnvironmentResult (Get-ClaudeClockState) unknown 'malformed error'
    $script:clock=$ok.Replace('fixturePrivate.example.invalid,0x9','Local CMOS Clock')
    Assert-EnvironmentResult (Get-ClaudeClockState) review 'internal hardware clock'
    $script:clock=$ok.Replace($date,'unspecified')
    Assert-EnvironmentResult (Get-ClaudeClockState) unknown 'unspecified time'
    $script:clock=$ok.Replace($date,$now.AddDays(-8).ToString('M/d/yyyy h:mm:ss tt',$thread.CurrentCulture))
    Assert-EnvironmentResult (Get-ClaudeClockState) review 'stale success'
    $script:clock=$ok.Replace($date,$now.AddDays(4).ToString('M/d/yyyy h:mm:ss tt',$thread.CurrentCulture))
    Assert-EnvironmentResult (Get-ClaudeClockState) review 'future success'
    $script:clock=$ok+"`nSource: example.invalid"
    Assert-EnvironmentResult (Get-ClaudeClockState) unknown 'duplicate field'
    $script:clock=$ok.Replace('Last Sync Error','Other')
    Assert-EnvironmentResult (Get-ClaudeClockState) unknown 'missing error field'
    $script:clock='throw'
    Assert-EnvironmentResult (Get-ClaudeClockState) unknown 'no local time service access'
    $script:clock=$null
    Assert-EnvironmentResult (Get-ClaudeClockState) unknown 'missing time service output'
    $script:clock='???'
    Assert-EnvironmentResult (Get-ClaudeClockState) unknown 'unrecognized locale'
    $thread.CurrentCulture=[Globalization.CultureInfo]::GetCultureInfo('en-GB')
    $script:clock=$ok.Replace($date,$now.ToString('dd/MM/yyyy HH:mm:ss',$thread.CurrentCulture))
    Assert-EnvironmentResult (Get-ClaudeClockState) pass 'en-GB day first'
    $thread.CurrentCulture=[Globalization.CultureInfo]::GetCultureInfo('zh-CN')
    $script:clock=@"
Leap 指示符: 0(无警告)
层次: 3 (次引用 - 与(S)NTP 同步)
上次成功同步时间: $($now.ToString('yyyy/M/d HH:mm:ss',$thread.CurrentCulture))
源：fixturePrivate.example.invalid
上次同步错误: 0 (命令成功完成。)
上次成功同步时间后的时间: 172800s
"@
    Assert-EnvironmentResult (Get-ClaudeClockState) pass 'Chinese system status and full width colon'
} finally {$thread.CurrentCulture=$original}

# Service stopped after a normal NTP run. Supply actual event-shaped records
# to exercise the field reader as well as the decision, without accessing Windows.
function Get-WinEvent {
    [CmdletBinding()]param($FilterHashtable,[int]$MaxEvents)
    if($script:noLog -or $MaxEvents -ne 64 -or $FilterHashtable.ProviderName -ne 'Microsoft-Windows-Time-Service'){throw 'fixturePrivate'}
    switch($FilterHashtable.LogName){
        'System' {$script:systemLog}
        'Microsoft-Windows-Time-Service/Operational' {$script:timeLog}
        default {throw 'unexpected log'}
    }
}
function New-TestTimeRecord([int]$Id,[int]$RecordId,[hashtable]$Data=@{}){
    $row=[pscustomobject]@{Id=$Id;RecordId=$RecordId;ProcessId=777;Level=4;TimeCreated=$script:stamp;Fields=$Data}
    $row | Add-Member ScriptMethod Dispose {}
    $row | Add-Member ScriptMethod ToXml {
        $xml='<Event><EventData>'
        foreach($key in $this.Fields.Keys){$xml+='<Data Name="'+$key+'">'+$this.Fields[$key]+'</Data>'}
        $xml+'</EventData></Event>'
    }
    return $row
}
function Reset-TestTimeRun([int]$Days=-1){
    $script:stamp=[datetime]::UtcNow.AddDays($Days)
    $script:timeService=[pscustomobject]@{Status='Stopped';StartType='Manual'}
    $script:noLog=$false
    $script:clock=$null
    $script:timeLog=@(
        New-TestTimeRecord 258 18 @{ErrorMessage='0x00000000: 成功.'}
        New-TestTimeRecord 261 16 @{NewTime=$script:stamp.ToString('yyyy-MM-ddTHH:mm:ss.fffZ',[cultureinfo]::InvariantCulture)}
        New-TestTimeRecord 265 14 @{TimeSource='fixturePrivate.example.invalid';LocalStratumNumber='5'}
        New-TestTimeRecord 264 13 @{AllNtpServers='fixturePrivate.example.invalid;'}
        New-TestTimeRecord 257 10
    )
    $script:systemLog=@(New-TestTimeRecord 35 55)
}
Reset-TestTimeRun
$record=Get-ClaudeClockState
Assert-EnvironmentResult $record pass 'stopped service with verified NTP source and clock update'
if($record.Evidence[0] -notmatch $script:stamp.ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss',[cultureinfo]::InvariantCulture)){throw 'incorrect local sync time'}
$script:timeService.StartType='Disabled'
Assert-EnvironmentResult (Get-ClaudeClockState) unknown 'disabled service cannot reuse historical success'
Reset-TestTimeRun
$script:clock=$ok.Replace('0(no warning)','3(not synchronized)')
Assert-EnvironmentResult (Get-ClaudeClockState) review 'do not hide current failure with history'
$script:clock='unreadable output'
Assert-EnvironmentResult (Get-ClaudeClockState) unknown 'malformed live data never replaced with a past success'
Reset-TestTimeRun -8
Assert-EnvironmentResult (Get-ClaudeClockState) review 'stale event'
Reset-TestTimeRun 1
Assert-EnvironmentResult (Get-ClaudeClockState) review 'future event'
foreach($omit in 257,258,261,264,265){
    Reset-TestTimeRun
    $script:timeLog=@($script:timeLog|Where-Object Id -ne $omit)
    Assert-EnvironmentResult (Get-ClaudeClockState) unknown "missing event $omit"
}
Reset-TestTimeRun
$script:timeLog[0].Fields.ErrorMessage='0x80000001: fixturePrivate'
Assert-EnvironmentResult (Get-ClaudeClockState) unknown 'failed shutdown'
Reset-TestTimeRun
$script:timeLog[3].ProcessId=778
Assert-EnvironmentResult (Get-ClaudeClockState) unknown 'other service instance'
Reset-TestTimeRun
$script:timeLog[3].Fields.AllNtpServers='other.example.invalid;'
Assert-EnvironmentResult (Get-ClaudeClockState) unknown 'wrong NTP source'
Reset-TestTimeRun
$script:timeLog[2].Fields.LocalStratumNumber='16'
Assert-EnvironmentResult (Get-ClaudeClockState) unknown 'invalid NTP stratum'
Reset-TestTimeRun
$script:timeLog[1].Fields.NewTime='2026-12-26'
Assert-EnvironmentResult (Get-ClaudeClockState) unknown 'timestamp missing UTC'
Reset-TestTimeRun
$script:timeLog[2].TimeCreated=$script:stamp.AddHours(-1)
Assert-EnvironmentResult (Get-ClaudeClockState) unknown 'unrelated update far from sync'
Reset-TestTimeRun
$extra=New-TestTimeRecord 261 17 @{NewTime=$script:stamp.AddHours(1).ToString('o')}
$extra.TimeCreated=$script:stamp.AddHours(1)
$script:timeLog=@($script:timeLog[0],$extra)+$script:timeLog[1..4]
Assert-EnvironmentResult (Get-ClaudeClockState) unknown 'do not associate a later adjustment with an old NTP source'
Reset-TestTimeRun
$script:timeLog=@($script:timeLog[0],(New-TestTimeRecord 260 17 @{LeapIndicator='3';LastSyncError='1'}))+$script:timeLog[1..4]
Assert-EnvironmentResult (Get-ClaudeClockState) unknown 'later operational failure'
Reset-TestTimeRun
$script:systemLog[0].ProcessId=992
Assert-EnvironmentResult (Get-ClaudeClockState) unknown 'unrelated system event'
Reset-TestTimeRun
$warning=New-TestTimeRecord 47 56
$warning.Level=3
$script:systemLog=@($warning)+$script:systemLog
Assert-EnvironmentResult (Get-ClaudeClockState) unknown 'newer system warning invalidates sync'
Reset-TestTimeRun
$script:systemLog=@()
Assert-EnvironmentResult (Get-ClaudeClockState) unknown 'no matching system event'
Reset-TestTimeRun
$script:noLog=$true
Assert-EnvironmentResult (Get-ClaudeClockState) unknown 'access denied to log'

function Resolve-ProxyOnlyProgram([string]$Path) {
    if($script:pathMissing){throw 'fixturePrivate'}
    $Path
    'D:\Apps\firefox.exe'
}
function Get-ClaudeFirefoxShortcutStatus([string]$FirefoxPath) {
    return [pscustomobject]@{Valid=($script:valid -and $FirefoxPath -eq $script:exe);FirefoxPath=$script:target}
}
function Get-ClaudeFirefoxFileVersion([string]$Path) {
    if ($Path -ne $script:exe) {throw 'fixturePrivate'}
    $script:version
}
$script:exe='C:\Users\fixturePrivate\firefox.exe'
$script:target=$script:exe
$script:valid=$true
$script:pathMissing=$false
$script:version='143.0.1'
$checks=[Collections.Generic.List[object]]::new()
foreach($id in 'default-browser','firefox-profile','webrtc','firefox-proxy-guard','firefox-dns-guard',
    'firefox-location','firefox-devices','windows-firewall','firewall-coverage') {
    $checks.Add([pscustomobject]@{id=$id;automated=$true;status='pass'})
}
function Get-FixtureProtection {Get-ClaudeUpdateProtection -FirefoxPath $script:exe -Checks $checks}
$r=Get-FixtureProtection
Assert-EnvironmentResult $r pass 'current signed Firefox with dedicated settings, coverage and system firewall'
if(($r.Evidence -join '') -notmatch '143\.0\.1'){throw 'Missing current version'}
foreach ($row in $checks) {
    $row.status='unknown'
    Assert-EnvironmentResult (Get-FixtureProtection) unknown "missing proof $($row.id)"
    $row.status='review'
    Assert-EnvironmentResult (Get-FixtureProtection) review "review $($row.id)"
    $row.status='pass'
}
$checks[3].status='risk'
Assert-EnvironmentResult (Get-FixtureProtection) risk 'proxy anomaly survives aggregate'
$checks[3].status='pass'
$checks[0].automated=$false
Assert-EnvironmentResult (Get-FixtureProtection) unknown 'manual shortcut does not count'
$checks[0].automated=$true
$script:version='fixturePrivate'
Assert-EnvironmentResult (Get-FixtureProtection) unknown 'suppress malformed file metadata'
$script:version='123.1'
$script:pathMissing=$true
Assert-EnvironmentResult (Get-FixtureProtection) unknown 'moved or unreadable binary'
$script:pathMissing=$false
$script:valid=$false
Assert-EnvironmentResult (Get-FixtureProtection) review 'signature or shortcut no longer valid'
$script:valid=$true
$script:target='C:\Other\firefox.exe'
Assert-EnvironmentResult (Get-FixtureProtection) review 'launcher now points elsewhere'
$script:target=$script:exe
$checks.Add($checks[0])
Assert-EnvironmentResult (Get-FixtureProtection) unknown 'duplicate evidence rejected'
Assert-EnvironmentResult (Get-ClaudeUpdateProtection -FirefoxPath '' -Checks @()) unknown 'no program or evidence'
