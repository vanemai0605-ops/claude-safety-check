#Requires -Version 5.1
# All addresses below are literal test data. Both I/O boundaries are replaced
# before the first assertion. Never query a real listener, proxy or network.
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path $PSScriptRoot -Parent) 'claude-safety-check\scripts\PublicEgress.ps1')

$script:fixtureIo=@{reads=0;listenerCalls=0;listenerOk=$true;changed=$false;fail=$false;port=0;owner=0;response=''}
function Test-ClaudeEgressListener {
    param($Port,$OwnerId)
    $script:fixtureIo.listenerCalls++
    $script:fixtureIo.owner=$OwnerId
    if($script:fixtureIo.changed -and $script:fixtureIo.reads -gt 0){return $false}
    return ($script:fixtureIo.listenerOk -and $Port -eq 7892 -and $OwnerId -eq 101)
}
function Read-ClaudeEgressTrace {
    param($Port)
    $script:fixtureIo.reads++
    $script:fixtureIo.port=$Port
    if($script:fixtureIo.fail){throw 'Fixture timeout at 1.1.1.1. DO-NOT-EXPORT'}
    return $script:fixtureIo.response
}

function Assert-EgressCase([bool]$Ok,[string]$Label){
    if(-not $Ok){throw "FAIL $Label"}
    "PASS $Label"
}

function New-TraceText([string]$Ip='1.1.1.1',[string]$Loc='US'){
    return @('fl=fixture','h=www.cloudflare.com',"ip=$Ip",'uag=DO-NOT-EXPORT','ts=12345',"loc=$Loc",'tls=TLSv1.3','') -join "`n"
}

function Test-RedactedTrace($Value,[string]$Address='1.1.1.1'){
    $text=ConvertTo-Json -InputObject $Value -Depth 12 -Compress
    return (-not $text.Contains($Address) -and $text -notmatch 'DO-NOT-EXPORT|2606:4700:4700:|1\.1\.1\.1')
}

$trace=New-TraceText
foreach($fixture in @(
    @{ip='1.1.1.1';loc='US';expected='US';status='pass';family='IPv4'}
    @{ip='1.1.1.1';loc='CA';expected='US';status='review';family='IPv4'}
    @{ip='2606:4700:4700::1111';loc='US';expected='US';status='pass';family='IPv6'}
    @{ip='2606:4700:4700::1111';loc='CA';expected='US';status='review';family='IPv6'}
)){
    $text=New-TraceText $fixture.ip $fixture.loc
    if($fixture.family -eq 'IPv6'){$text=$text.Replace("`n","`r`n")}
    $parsed=ConvertFrom-ClaudeEgressTrace -Text $text -ExpectedCountry $fixture.expected
    Assert-EgressCase ($parsed.Status -eq $fixture.status -and $parsed.Country -eq $fixture.loc -and
        $parsed.Family -eq $fixture.family -and (Test-RedactedTrace $parsed $fixture.ip)) "$($fixture.family) $($fixture.status) and minimized output"
}
$result=ConvertFrom-ClaudeEgressTrace -Text $trace -ExpectedCountry ''
Assert-EgressCase ($result.Status -eq 'unknown' -and (Test-RedactedTrace $result)) 'no expected country is inconclusive'
foreach($invalid in @(
    'not-an-ip','999.1.1.1','1.1.1.1:443','1.1','001.001.001.001','0.0.0.0','0.1.2.3','10.1.2.3','100.64.0.1','100.127.255.254',
    '127.0.0.1','169.254.1.2','172.16.1.1','172.31.255.254','192.168.1.1','192.0.2.1','198.18.0.1',
    '198.19.2.3','198.51.100.1','203.0.113.1','224.0.0.1','240.1.2.3','255.255.255.255',
    '::','::1','::ffff:1.1.1.1','::ffff:101:101','fe80::123','fc00::42','fd00::1','ff02::1','2001:db8::1',
    '2002::1','3fff::42','2001:0:1234::1','2001:2::1'
)){
    $result=ConvertFrom-ClaudeEgressTrace -Text (New-TraceText $invalid) -ExpectedCountry 'US'
    Assert-EgressCase ($result.Status -eq 'unknown' -and (Test-RedactedTrace $result $invalid)) "invalid or non-public address $invalid"
}
foreach($name in 'h','ip','loc'){
    $line=@($trace -split "`n" | Where-Object {$_ -like "$name=*"})[0]
    $missing=$trace.Replace("$line`n",'')
    $duplicate=$trace+"$line`n"
    foreach($text in $missing,$duplicate){
        $result=ConvertFrom-ClaudeEgressTrace -Text $text -ExpectedCountry 'US'
        Assert-EgressCase ($result.Status -eq 'unknown' -and (Test-RedactedTrace $result)) "missing or duplicate $name"
    }
}
foreach($invalidText in @(
    'no trace available'
    ($trace.Replace('www.cloudflare.com','www.cloudflare.com.invalid'))
    ($trace.Replace('loc=US','loc='))
    ($trace.Replace('loc=US','loc=USA'))
    ($trace.Replace('loc=US','loc=U1'))
    ($trace.Replace('loc=US','loc=XX'))
    ($trace.Replace('loc=US','loc=ZZ'))
    ($trace.Replace('ip=1.1.1.1','ip='))
    ($trace+"truncated")
    ($trace+"fl=duplicate")
    ($trace+"oversized="+('X'*8192))
)){
    $result=ConvertFrom-ClaudeEgressTrace -Text $invalidText -ExpectedCountry 'US'
    Assert-EgressCase ($result.Status -eq 'unknown' -and (Test-RedactedTrace $result)) 'malformed trace rejected'
}
Assert-EgressCase ($script:fixtureIo.reads -eq 0 -and $script:fixtureIo.listenerCalls -eq 0) 'trace parser is local'

$required=@('proxy-listener','default-browser','firefox-profile','firefox-proxy-guard','firefox-dns-guard','firewall-coverage')
function New-EgressReport {
    $script:fixtureIo.reads=0
    $script:fixtureIo.listenerCalls=0
    $script:fixtureIo.listenerOk=$true
    $script:fixtureIo.changed=$false
    $script:fixtureIo.fail=$false
    $script:fixtureIo.response=New-TraceText
    $checks=@(foreach($name in $required+@('firefox-connections','public-egress')){
        $manual=($name -eq 'public-egress')
        [pscustomobject]@{
            id=$name
            category=if($name -in 'default-browser','firefox-profile'){'浏览器隔离'}else{'网络链路'}
            status=if($manual){'unknown'}elseif($name -eq 'firefox-connections'){'info'}else{'pass'}
            source=if($manual){'manual'}else{'collector'}
            confirmationKey=if($manual){'a'*64}else{''}
            automated=(-not $manual); blocking=$false; summary=''; evidence=@(); remediation=''
        }
    })
    [pscustomobject]@{profileId='1'*64;proxyPort=7892;listenerPid=101;checks=$checks}
}

function Assert-MockedEgress($Report,[string]$Status,[int]$Reads,[string]$Label){
    $output=@(Invoke-ClaudePublicEgress -Report $Report -ExpectedCountry 'US')
    $item=$Report.checks | Where-Object id -eq 'public-egress'
    $valid=($script:fixtureIo.reads -eq $Reads -and $item.status -eq $Status -and $item.automated -eq $true -and
        $item.source -eq 'egress' -and $item.summary -and (Test-RedactedTrace $Report) -and (Test-RedactedTrace $output))
    if($Reads){
        $valid=($valid -and $script:fixtureIo.port -eq 7892 -and $script:fixtureIo.owner -eq 101 -and
            $script:fixtureIo.listenerCalls -gt 0)
    }
    if($Status -in 'pass','review'){$valid=($valid -and @($item.evidence).Count -gt 0)}
    Assert-EgressCase $valid $Label
}
$report=New-EgressReport
Assert-MockedEgress $report 'pass' 1 'matching egress with verified listener and bound port'
$report=New-EgressReport
$script:fixtureIo.response=New-TraceText '2606:4700:4700::1111' 'CA'
Assert-MockedEgress $report 'review' 1 'unexpected egress country'
$report=New-EgressReport
$script:fixtureIo.response='DO-NOT-EXPORT'
Assert-MockedEgress $report 'unknown' 1 'unreadable result never becomes manual'
$report=New-EgressReport
$script:fixtureIo.fail=$true
Assert-MockedEgress $report 'unknown' 1 'read exception never becomes manual or reveals error text'
$report=New-EgressReport
$script:fixtureIo.listenerOk=$false
Assert-MockedEgress $report 'unknown' 0 'changed listener does not issue a request'
Assert-EgressCase (($report.checks|Where-Object id -eq 'proxy-listener').status -eq 'review') 'revoke listener before request'
$report=New-EgressReport
$script:fixtureIo.changed=$true
Assert-MockedEgress $report 'unknown' 1 'listener changed during request invalidates result'
Assert-EgressCase (($report.checks|Where-Object id -eq 'proxy-listener').status -eq 'review') 'revoke listener after request'
$report=New-EgressReport
$script:fixtureIo.changed=$true
$script:fixtureIo.fail=$true
Assert-MockedEgress $report 'unknown' 1 'listener disappears during request failure'
Assert-EgressCase (($report.checks|Where-Object id -eq 'proxy-listener').status -eq 'review') 'revoke listener after exception'
$report=New-EgressReport
$output=@(Invoke-ClaudePublicEgress -Report $report -ExpectedCountry '')
$item=$report.checks | Where-Object id -eq 'public-egress'
Assert-EgressCase ($script:fixtureIo.reads -eq 1 -and $item.status -eq 'unknown' -and $item.automated -and
    $item.source -eq 'egress' -and $item.summary -match 'US' -and $item.summary -match 'IPv4' -and
    (Test-RedactedTrace $report) -and (Test-RedactedTrace $output)) 'display country and family without passing an unset expectation'
foreach($code in 'ZZ','XX','USA'){
    $report=New-EgressReport
    $output=@(Invoke-ClaudePublicEgress -Report $report -ExpectedCountry $code)
    $item=$report.checks | Where-Object id -eq 'public-egress'
    Assert-EgressCase ($script:fixtureIo.reads -eq 0 -and $item.status -eq 'unknown' -and $item.automated) "invalid expected country $code"
}
foreach($id in $required){
    $report=New-EgressReport
    ($report.checks | Where-Object id -eq $id).status='unknown'
    Assert-MockedEgress $report 'unknown' 0 "$id not verified"
    $report=New-EgressReport
    $report.checks=@($report.checks | Where-Object id -ne $id)
    Assert-MockedEgress $report 'unknown' 0 "$id absent"
    $report=New-EgressReport
    ($report.checks | Where-Object id -eq $id).automated=$false
    Assert-MockedEgress $report 'unknown' 0 "$id manual pass disallowed"
    $report=New-EgressReport
    $report.checks+=@($report.checks | Where-Object id -eq $id)
    Assert-MockedEgress $report 'unknown' 0 "$id duplicate"
}
foreach($port in -1,0,65536){
    $report=New-EgressReport
    $report.proxyPort=$port
    Assert-MockedEgress $report 'unknown' 0 "invalid port $port"
}
foreach($owner in -1,0){
    $report=New-EgressReport
    $report.listenerPid=$owner
    Assert-MockedEgress $report 'unknown' 0 "invalid listener PID $owner"
}
foreach($badKey in '',('Z'*64),('A'*64),('a'*63)){
    $report=New-EgressReport
    ($report.checks | Where-Object id -eq 'public-egress').confirmationKey=$badKey
    Assert-MockedEgress $report 'unknown' 0 'invalid or missing context key'
}
$report=New-EgressReport
($report.checks | Where-Object id -eq 'firefox-connections').status='risk'
Assert-MockedEgress $report 'unknown' 0 'network risk blocks public request'
foreach($layer in 'proxy-layers','proxy-bypass','ipv6-local'){
    $report=New-EgressReport
    $report.checks+=[pscustomobject]@{id=$layer;category='网络链路';status='review'}
    Assert-MockedEgress $report 'pass' 1 "independent $layer note permits pinned probe"
    $report=New-EgressReport
    $report.checks+=[pscustomobject]@{id=$layer;category='网络链路';status='risk'}
    Assert-MockedEgress $report 'unknown' 0 "active $layer risk still blocks"
}
$report=New-EgressReport
($report.checks | Where-Object id -eq 'firefox-connections').status='review'
Assert-MockedEgress $report 'unknown' 0 'direct connection review remains blocking'
