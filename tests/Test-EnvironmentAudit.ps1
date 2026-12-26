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
    if ($Name -ne 'MpsSvc' -or $script:service -eq 'throw') {throw 'fixturePrivate'}
    if ($script:service) {[pscustomobject]@{Name=$Name;Status=$script:service}}
}
function Get-NetFirewallProfile {
    [CmdletBinding()]param([string]$PolicyStore)
    if ($PolicyStore -ne 'ActiveStore' -or $script:profileError) {throw 'fixturePrivate'}
    $script:profiles
}
$script:service='Running'
$script:profileError=$false
$script:profiles=@('Private','Domain','Public' | ForEach-Object {[pscustomobject]@{Name=$_;Enabled=$true}})
Assert-EnvironmentResult (Get-ClaudeFirewallState) pass 'running service and three effective profiles'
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
