#Requires -Version 5.1
# Only synthetic readings. Redirect all state to a fresh temp directory, and
# replace proxy, listener and browser I/O before running any assertions.
$ErrorActionPreference='Stop'
$skill=Join-Path (Split-Path $PSScriptRoot -Parent) 'claude-safety-check'
foreach($file in 'ClaudeSafetyState','Collector.Common','PublicEgress','BrowserNetwork','DevicePreset'){
    . (Join-Path $skill "scripts\$file.ps1")
}
$script:lab=Join-Path ([IO.Path]::GetTempPath()) ('NetworkChecks-'+[guid]::NewGuid().ToString('N'))
function Get-ClaudeAuditPath([string]$Name){
    if($Name -notin 'egress-history.json','webrtc-runtime.json'){throw 'Unexpected fixture path'}
    return Join-Path $script:lab $Name
}
function Get-ClaudePresetFile {return Join-Path $script:lab 'device-preset.json'}
function Assert-NetworkCase([bool]$Ok,[string]$Label){
    if(-not $Ok){throw "FAIL $Label"}
    "PASS $Label"
}
& {
    function Get-ClaudeWindowsLanguages { [pscustomobject]@{Display='fr-FR';Format='de-DE'} }
    $device=Get-ClaudeDeviceSettings
    Assert-NetworkCase ($device.Display -eq 'fr-FR' -and $device.Format -eq 'de-DE' -and ($device.Languages -join ',') -eq 'de-DE,fr-FR') 'use Windows locale rather than shell locale'
    function Get-ClaudeWindowsLanguages { [pscustomobject]@{Display='de-DE';Format='de-DE'} }
    Assert-NetworkCase ((Get-ClaudeDeviceSettings).Languages.Count -eq 1) 'deduplicate display and format'
    function Get-ClaudeWindowsLanguages { throw 'Missing native UI language' }
    $device=Get-ClaudeDeviceSettings
    Assert-NetworkCase (-not $device.Display -and -not $device.Languages.Count -and $device.TimeZoneId) 'unavailable Windows language not inferred from host'
}
function New-Reading([int]$Family=4,[string]$Country='US',[string]$Mark='a'){
    [pscustomobject]@{family=$Family;country=$Country;fingerprint=$Mark*64}
}
function New-BrowserFixture {
    [pscustomobject]@{
        browser=New-Reading;v4=New-Reading;v6=New-Reading 6 'US' 'b';rtc=$false
        dns=[pscustomobject]@{count=2;unlocated=0;countries=@('US')}
    }
}
function New-NetworkRows {
    $result=@{}
    foreach($id in @($script:networkLabels.Keys)+@('public-egress','webrtc-runtime','windows-firewall','firewall-coverage','firefox-update','proxy-extensions')){
        $result[$id]=[pscustomobject]@{
            id=$id;status=if($id -in 'windows-firewall','firewall-coverage','firefox-update','proxy-extensions'){'pass'}else{'unknown'}
            automated=$true;source='collector';summary='';evidence=@();remediation=''
        }
    }
    return $result
}
function Get-BrowserFixtureResults($Sample,[string]$Expected='US'){
    $rows=New-NetworkRows
    $seen=@{cloudflare=New-Reading}
    Set-ClaudeBrowserFindings $rows $Sample $seen $Expected
    return $rows
}
function Invoke-ClaudePublicEgress($Report,$ExpectedCountry,$Observation){
    $script:io.proxy++
    if(-not $script:io.noResponse){
        $Observation.cloudflare=New-Reading
        ($Report.checks | Where-Object id -eq 'public-egress').status='pass'
    }
}
function Read-ClaudeEgressTrace {throw 'No network allowed'}
function Test-ClaudeEgressListener($Port,$OwnerId){
    return ($Port -eq 7892 -and $OwnerId -eq 100 -and -not $script:io.before -and (-not $script:io.changed -or $script:io.online -eq 0))
}
function Get-ClaudeFileStamp {return 'browser-version'}
function Start-ClaudeBrowserSample($Entry,[int]$Port,[bool]$Online){
    if($Online){$script:io.online++}else{$script:io.local++}
    if($script:io.failed){throw 'Synthetic worker failure'}
    return $script:io.sample
}

function Invoke-FixtureAudit([switch]$Simple,[switch]$Deep,[switch]$NoFirewall,[switch]$NoExtensions,[string]$ProfileId=('1'*64)){
    $script:io.proxy=0; $script:io.online=0; $script:io.local=0
    $rows=New-NetworkRows
    if($NoFirewall){$rows['windows-firewall'].status='unknown'}
    if($NoExtensions){$rows['proxy-extensions'].status='review'}
    $report=[pscustomobject]@{profileId=$ProfileId;proxyPort=7892;listenerPid=100;mode='offline-local';checks=@($rows.Values)}
    $entry=[pscustomobject]@{Valid=$true;ProfilePath=$script:lab;FirefoxPath='fixture'}
    Invoke-ClaudeNetworkAudit -Report $report -Entry $entry -BrowserStamp 'browser-version' -UserStamp $script:stamp -Simple:$Simple -Deep:$Deep -ExpectedCountry 'US'
    $expectedMode=if($Deep){'browser-network'}elseif($Simple){'proxy-egress'}else{'offline-local'}
    if($report.mode -ne $expectedMode){throw 'Unexpected network mode'}
    return $rows
}

$rows=Get-BrowserFixtureResults (New-BrowserFixture)
foreach($id in 'firefox-egress','ipv4-egress','ipv6-egress','egress-consistency','dns-egress'){
    Assert-NetworkCase ($rows[$id].status -eq 'pass') "dual stack $id"
}
Assert-NetworkCase (($rows|ConvertTo-Json -Depth 6) -notmatch '[a-f0-9]{64}') 'no raw fingerprints in reports'
foreach($missing in 'v4','v6'){
    $f=New-BrowserFixture
    $f.$missing=$null
    $rows=Get-BrowserFixtureResults $f
    $absent=if($missing -eq 'v4'){'ipv4-egress'}else{'ipv6-egress'}
    $present=if($missing -eq 'v4'){'ipv6-egress'}else{'ipv4-egress'}
    Assert-NetworkCase ($rows[$absent].status -eq 'unknown' -and $rows[$present].status -eq 'pass' -and
        $rows['egress-consistency'].status -eq 'unknown') "$missing absent does not prove consistency"
}
$f=New-BrowserFixture
$f.browser=New-Reading 6 'CA'
$rows=Get-BrowserFixtureResults $f
Assert-NetworkCase ($rows['firefox-egress'].status -eq 'review' -and $rows['egress-consistency'].status -eq 'review') 'browser route mismatch'
$rows=Get-BrowserFixtureResults (New-BrowserFixture) 'CA'
Assert-NetworkCase ($rows['egress-consistency'].status -eq 'pass' -and $rows['ipv6-egress'].status -eq 'review' -and
    $rows['dns-egress'].status -eq 'review') 'consistent readings may differ from expectation'
$rows=Get-BrowserFixtureResults (New-BrowserFixture) ''
Assert-NetworkCase ($rows['firefox-egress'].status -eq 'unknown' -and $rows['dns-egress'].status -eq 'unknown') 'no region expectation'
$rows=Get-BrowserFixtureResults $null
Assert-NetworkCase (-not @($rows.Values | Where-Object {$_.id -in $script:networkLabels.Keys -and $_.status -ne 'unknown'}).Count) 'empty response'
$f=New-BrowserFixture
$f.v4.family=6; $f.v6.fingerprint='bad'; $f.browser.country='ZZ'
$rows=Get-BrowserFixtureResults $f
Assert-NetworkCase ($rows['firefox-egress'].status -eq 'unknown' -and $rows['ipv4-egress'].status -eq 'unknown' -and
    $rows['ipv6-egress'].status -eq 'unknown') 'wrong family, invalid country and malformed fingerprint'
foreach($case in @(
    @{count=0;unlocated=0;countries=@();status='unknown'}
    @{count=1;unlocated=0;countries=@('US','CA');status='unknown'}
    @{count=2;unlocated=1;countries=@('US');status='unknown'}
    @{count=3;unlocated=0;countries=@('US','CA');status='review'}
    @{count=2;unlocated=0;countries=@('ZZ');status='unknown'}
    @{count=257;unlocated=0;countries=@('US');status='unknown'}
    @{count=1;unlocated=0;countries='US';status='unknown'}
)){
    $f=New-BrowserFixture
    $f.dns=[pscustomobject]$case
    $rows=Get-BrowserFixtureResults $f
    Assert-NetworkCase ($rows['dns-egress'].status -eq $case.status) "DNS $($case.count) reported, $($case.unlocated) unlocated, $($case.status)"
}

$history=Get-ClaudeAuditPath 'egress-history.json'
$runtime=Get-ClaudeAuditPath 'webrtc-runtime.json'
$preset=Get-ClaudePresetFile
$pref=Join-Path $script:lab 'user.js'
$null=[IO.Directory]::CreateDirectory($script:lab)
try{
    $profile='1'*64
    $change=(New-NetworkRows)['ip-change']
    Update-ClaudeAddressHistory $change $profile @{}
    Assert-NetworkCase ($change.status -eq 'unknown' -and -not [IO.File]::Exists($history)) 'empty observation does not create a baseline'
    $observed=@{browser=New-Reading;v6=New-Reading 6 'US' 'b'}
    Update-ClaudeAddressHistory $change $profile $observed
    Assert-NetworkCase ($change.status -eq 'info' -and [IO.File]::Exists($history)) 'DPAPI establishes first sample'
    $content=[IO.File]::ReadAllText($history)
    $record=Read-ClaudeBoundRecord $history
    Assert-NetworkCase ($record.payload -and $content -notmatch 'browser-4|v6-6|a{64}|b{64}') 'no plaintext fingerprint'
    Update-ClaudeAddressHistory $change $profile @{browser=New-Reading}
    Assert-NetworkCase ($change.status -eq 'pass') 'same sample with one target missing'
    Update-ClaudeAddressHistory $change $profile @{v6=New-Reading 6 'US' 'c'}
    Assert-NetworkCase ($change.status -eq 'review') 'prior target retained across partial readings'
    $up=[pscustomobject]@{id='upstream-loss-test';confirmationKey='1'*64;summary=''}
    $bound=[pscustomobject]@{profileId=$profile;checks=@($up)}
    Set-ClaudeUpstreamBinding $bound
    Assert-NetworkCase (-not $up.confirmationKey) 'unresolved exit change suspends previous upstream approval'
    foreach($sample in @(@{cloudflare=New-Reading},@{cloudflare=New-Reading},@{browser=New-Reading})){
        $change=(New-NetworkRows)['ip-change']
        Update-ClaudeAddressHistory $change $profile $sample
        Assert-NetworkCase ($change.status -eq 'review' -and $change.summary.Contains('IPv6')) 'unmeasured IPv6 warning survives simple and incomplete deep rounds'
    }
    Update-ClaudeAddressHistory $change $profile @{v6=New-Reading 6 'US' 'c'}
    Assert-NetworkCase ($change.status -eq 'pass') 'matching IPv6 recheck clears its own warning'
    $up.confirmationKey='1'*64
    Set-ClaudeUpstreamBinding $bound
    $afterChange=$up.confirmationKey
    Assert-NetworkCase ($afterChange -cmatch '^[a-f0-9]{64}$' -and $afterChange -ne '1'*64) 'old approval cannot return after new address becomes stable'
    Update-ClaudeAddressHistory $change $profile @{cloudflare=New-Reading}
    $up.confirmationKey='1'*64
    Set-ClaudeUpstreamBinding $bound
    Assert-NetworkCase ($up.confirmationKey -ceq $afterChange) 'unchanged address does not require a fresh manual test'
    & {
        function Write-ClaudePrivateState {throw 'fixture disk full'}
        $change=(New-NetworkRows)['ip-change']
        Update-ClaudeAddressHistory $change $profile @{browser=New-Reading 4 'US' 'f'}
        $testUp=[pscustomobject]@{id='upstream-loss-test';confirmationKey='1'*64;summary='';status='unknown'}
        Set-ClaudeUpstreamBinding @{profileId=$profile;checks=@($testUp,$change)}
        Assert-NetworkCase ($change.status -eq 'review' -and -not $testUp.confirmationKey) 'failed save cannot hide changed address or renew approval'
        $rows=New-NetworkRows
        $rows['proxy-listener']=[pscustomobject]@{id='proxy-listener';status='pass';summary=''}
        $testUp.confirmationKey='1'*64
        $rows['upstream-loss-test']=$testUp
        $rows['dns-disconnect-test']=[pscustomobject]@{id='dns-disconnect-test';status='risk';confirmationKey='a'*64}
        Reset-ClaudeChangedListener $rows @{}
        Set-ClaudeUpstreamBinding @{profileId=$profile;checks=$rows.Values}
        Assert-NetworkCase (-not $testUp.confirmationKey -and $rows['proxy-listener'].status -eq 'review') 'transient listener failure revokes manual approval'
        Assert-NetworkCase ($rows['dns-disconnect-test'].status -eq 'risk') 'transient listener failure preserves prior risk'
    }
    Update-ClaudeAddressHistory $change $profile @{browser=New-Reading 6}
    Assert-NetworkCase ($change.status -eq 'review') 'protocol change'
    Update-ClaudeAddressHistory $change ('2'*64) $observed
    Assert-NetworkCase ($change.status -eq 'info') 'different profile starts a new baseline'
    [IO.File]::WriteAllText($history,('{"profile":"'+$profile+'","payload":"invalid"}'))
    Update-ClaudeAddressHistory $change $profile $observed
    Assert-NetworkCase ($change.status -eq 'unknown') 'malformed protected state never passes'
    Set-ClaudeUpstreamBinding $bound
    Assert-NetworkCase (-not $up.confirmationKey) 'unreadable history suspends upstream confirmation'
    [IO.File]::Delete($history)

    $script:io=@{sample=New-BrowserFixture;changed=$false;noResponse=$false;failed=$false}
    $template=[IO.File]::ReadAllText((Join-Path $skill 'assets\firefox\user.js'))
    [IO.File]::WriteAllText($pref,$template.Replace('__PROXY_PORT__','7892'))
    $script:stamp=(Get-FileHash -LiteralPath $pref).Hash
    $rows=Invoke-FixtureAudit
    Assert-NetworkCase ($rows['webrtc-runtime'].status -eq 'pass' -and $script:io.local -eq 1 -and $script:io.proxy -eq 0 -and
        $script:io.online -eq 0) 'offline WebRTC probe only'
    $rows=Invoke-FixtureAudit
    Assert-NetworkCase ($rows['webrtc-runtime'].source -eq 'browser-probe' -and $script:io.local -eq 0) 'cached runtime result'
    $cache=Read-ClaudeBoundRecord $runtime
    $cache.utc=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()-86400
    Write-ClaudePrivateState $runtime $cache
    $script:io.sample.rtc=$true
    $rows=Invoke-FixtureAudit
    Assert-NetworkCase ($script:io.local -eq 1 -and $rows['webrtc-runtime'].status -eq 'review') 'expired result retested and WebRTC available'
    $rows=Invoke-FixtureAudit -ProfileId ('2'*64)
    Assert-NetworkCase ($script:io.local -eq 1) 'profile change discards cached WebRTC'
    $script:io.sample.rtc=$false
    $rows=Invoke-FixtureAudit -Simple
    Assert-NetworkCase ($script:io.proxy -eq 1 -and $script:io.online -eq 0 -and $rows['proxy-upstream'].status -eq 'pass') 'simple does not enable the deep probe'
    $rows=Invoke-FixtureAudit -Simple -Deep
    Assert-NetworkCase ($script:io.proxy -eq 1 -and $script:io.online -eq 1 -and $rows['dns-egress'].source -eq 'browser-probe' -and
        $rows['egress-consistency'].status -eq 'pass') 'combined is one proxy and one browser reading'
    $rows=Invoke-FixtureAudit -Deep -NoFirewall
    Assert-NetworkCase ($script:io.proxy -eq 0 -and $script:io.online -eq 0 -and $script:io.local -eq 0) 'unverified firewall prevents all probes'
    $rows=Invoke-FixtureAudit -Deep -NoExtensions
    Assert-NetworkCase ($script:io.online -eq 0) 'extension uncertainty blocks online browser'
    $script:io.noResponse=$true
    $rows=Invoke-FixtureAudit -Deep
    Assert-NetworkCase ($script:io.online -eq 0 -and $rows['proxy-upstream'].status -eq 'unknown') 'missing proxy response blocks deep probe'
    $script:io.noResponse=$false
    $script:io.before=$true
    $rows=Invoke-FixtureAudit -Deep
    Assert-NetworkCase ($script:io.online -eq 0 -and $rows['public-egress'].status -eq 'unknown' -and
        $rows['proxy-upstream'].status -eq 'unknown' -and $rows['ip-change'].status -eq 'unknown') 'changed listener before browser sample clears readings'
    $script:io.before=$false
    $script:io.changed=$true
    $rows=Invoke-FixtureAudit -Deep
    Assert-NetworkCase ($script:io.online -eq 1 -and $rows['public-egress'].status -eq 'unknown' -and
        $rows['dns-egress'].status -eq 'unknown') 'changed listener invalidates readings'
    $script:io.changed=$false
    $script:io.sample.rtc=$true
    $rows=Invoke-FixtureAudit -Deep
    Assert-NetworkCase ($rows['webrtc-runtime'].status -eq 'review' -and $rows['dns-egress'].status -eq 'unknown') 'runtime WebRTC warning prevents browser passes'
    $script:io.failed=$true
    $rows=Invoke-FixtureAudit -Deep
    Assert-NetworkCase ($rows['webrtc-runtime'].status -eq 'unknown' -and $rows['firefox-egress'].status -eq 'unknown') 'worker failure'
    [IO.File]::AppendAllText($pref,"unexpected")
    $rows=Invoke-FixtureAudit -Deep
    Assert-NetworkCase ($script:io.online -eq 0 -and $script:io.local -eq 0) 'nonmatching template blocks browser'

    Assert-NetworkCase ($null -eq (Read-ClaudeDevicePreset)) 'no default preset'
    $settings=[pscustomobject]@{TimeZoneId='UTC';Languages=@('en-US','zh-CN')}
    Save-ClaudeDevicePreset -Settings $settings
    $read=Read-ClaudeDevicePreset
    Assert-NetworkCase ($read.TimeZoneId -eq 'UTC' -and $read.Languages.Count -eq 2) 'local preset round trip'
    foreach($bad in @(
        @{TimeZoneId='Invalid';Languages=@('en-US')}
        @{TimeZoneId='UTC';Languages=@()}
        @{TimeZoneId='UTC';Languages=@('!')}
        @{TimeZoneId='UTC';Languages='en-US'}
    )){
        $rejected=$false
        try{Save-ClaudeDevicePreset -Settings $bad}catch{$rejected=$true}
        Assert-NetworkCase ($rejected -and (Read-ClaudeDevicePreset).Languages.Count -eq 2) 'invalid preset cannot overwrite valid preset'
    }
    Remove-ClaudeDevicePreset
    Assert-NetworkCase (-not [IO.File]::Exists($preset)) 'clear temporary preset'
}finally{
    foreach($file in $history,$runtime,$preset,$pref){
        if([IO.Path]::GetDirectoryName($file) -eq $script:lab -and [IO.File]::Exists($file)){[IO.File]::Delete($file)}
    }
    [IO.Directory]::Delete($script:lab,$false)
}
