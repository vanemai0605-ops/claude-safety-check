#Requires -Version 5.1
# Synthetic inputs only. No browser, tracing, local profile, network or administrator access.
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path $PSScriptRoot -Parent) 'claude-safety-check\scripts\DisconnectEvidence.ps1')

function Assert-ProbeResult([bool]$Condition,[string]$Name){
    if(-not $Condition){throw "FAIL $Name"}
    "PASS $Name"
}

function New-WebFixture {
    [pscustomobject]@{
        actualPortClosed=$true; portReopened=$true; down_siteClosed=$true; down_dnsClosed=$true
        trace=$true; cacheControlCode=9501; incomplete=$false; cancel=$false
        steps=[pscustomobject]@{before='response';down_site='failed';down_dns='failed';after='response'}
        pids=[pscustomobject]@{live=@(100,101)}
    }
}

function New-TraceFixture {
    [pscustomobject]@{
        status='complete'; stopped=$true; cleaned=$true; timeout=$false; nearLimit=$false
        dnsEvents=7; namedDnsEvents=6; networkEvents=20; decodeErrors=0
        names=@(foreach($i in 0..5){
            [pscustomobject]@{index=$i;events=[int]($i -eq 0);targetEvents=0;ids=@()}
        })
        processes=@(foreach($number in 100,101){
            [pscustomobject]@{
                pid=$number; loopback=4; tcpConnect=0; tcpSend=0; tcpReceive=0
                udpSend=0; udpReceive=0; port53=0; port53ByteSwapped=0; unknown=0
            }
        })
    }
}

function New-ProbeReport {
    [pscustomobject]@{
        profileId='1'*64
        checks=@(foreach($id in 'kill-switch','dns-disconnect-test','public-egress'){
            $key=switch($id){'kill-switch'{'a'*64}; 'dns-disconnect-test'{'b'*64}; default{'c'*64}}
            [pscustomobject]@{
                id=$id; confirmationKey=$key; status='unknown'; automated=$false; source='manual'
                summary=''; remediation=''; evidence=@()
            }
        })
    }
}

# Parse the production command without running a privileged event collection.
$scriptPath=Join-Path (Split-Path $PSScriptRoot -Parent) 'claude-safety-check\scripts\probe\Measure-ClaudeSafeTrace.ps1'
$ast=[Management.Automation.Language.Parser]::ParseFile($scriptPath,[ref]$null,[ref]$null)
$logmanCalls=@($ast.FindAll({param($n)
    $n -is [Management.Automation.Language.CommandAst] -and $n.CommandElements[0].Extent.Text -eq '$logman'
},$true))
$starts=@($logmanCalls | Where-Object {$_.CommandElements[1].Extent.Text -eq 'create'})
Assert-ProbeResult ($starts.Count -eq 1 -and $starts[0].Extent.Text -match ' -ets\b' -and $starts[0].Extent.Text -notmatch ' -rf\b') 'direct ETW session never combines -ets and -rf'
Assert-ProbeResult (@($logmanCalls|Where-Object {$_.Extent.Text -eq '& $logman stop $session -ets'}).Count -eq 1 -and
    $ast.Extent.Text.Contains('$clock.Elapsed.TotalSeconds -lt $Seconds')) 'bounded duration and explicit stop'
$web=New-WebFixture
$trace=New-TraceFixture
$good=Get-ClaudeProbeAssessment $web $trace
Assert-ProbeResult ($good.web -eq 'pass' -and $good.dns -eq 'pass' -and $good.traceOk) 'complete before/down/after and positive controls'
foreach($scenario in ([ordered]@{
    'missing probe'={$w=$null}
    'missing trace'={$t=$null}
    'cancelled'={$w.cancel='closed-by-user'}
    'incomplete'={$w.incomplete='RuntimeError'}
    'before failed'={$w.steps.before='failed'}
    'after failed'={$w.steps.after='failed'}
    'site timeout'={$w.steps.down_site='timeout'}
    'DNS timeout'={$w.steps.down_dns='timeout'}
    'missing control'={$w.PSObject.Properties.Remove('cacheControlCode')}
    'invalid control'={$w.cacheControlCode='9501'}
    'unexpected cache hit'={$w.cacheControlCode=0}
    'non-string step'={$w.steps.before=@('response')}
    'port did not close'={$w.actualPortClosed=$false}
    'site not checked during outage'={$w.down_siteClosed=$false}
    'DNS not checked during outage'={$w.down_dnsClosed=$false}
    'no recovery'={$w.portReopened=$false}
    'missing trace flag'={$w.trace=$false}
    'failed trace'={$t.status='decoding-failed'}
    'timeout'={$t.timeout=$true}
    'near capacity'={$t.nearLimit=$true}
    'trace not stopped'={$t.stopped=$false}
    'trace not cleaned'={$t.cleaned=$false}
    'malformed stop flag'={$t.stopped='True'}
    'decode errors'={$t.decodeErrors=1}
    'no network events'={$t.networkEvents=0}
    'no DNS visibility'={$t.namedDnsEvents=0}
    'control never observed'={$t.names[0].events=0}
    'missing query entry'={$t.names=$t.names[0..4]}
    'wrong query order'={$t.names[4].index=2}
    'invalid query count'={$t.names[2].events=-1}
    'missing process'={$t.processes=@($t.processes[0])}
    'wrong process'={$t.processes[1].pid=111}
    'duplicate process'={$t.processes[1].pid=100;$w.pids.live=@(100,100)}
    'invalid process number'={$t.processes[1].pid=0;$w.pids.live=@(100,0)}
    'no loopback evidence'={$t.processes[0].loopback=0;$t.processes[1].loopback=0}
    'unclassified TCP'={$t.processes[1].unknown=1}
    'negative count'={$t.processes[1].tcpSend=-1}
    'invalid counter type'={$t.processes[0].udpSend='0'}
}).GetEnumerator()){
    $w=New-WebFixture
    $t=New-TraceFixture
    . $scenario.Value
    $result=Get-ClaudeProbeAssessment $w $t
    Assert-ProbeResult ($result.web -ne 'pass' -and $result.dns -ne 'pass') $scenario.Key
}

foreach($step in 'down_site','down_dns'){
    $w=New-WebFixture
    $w.steps.$step='response'
    $red=Get-ClaudeProbeAssessment $w $null
    Assert-ProbeResult ($red.web -eq 'risk' -and $red.dns -ne 'pass') "$step response blocks even without trace"
    $t=New-TraceFixture
    $t.processes[1].tcpConnect=1
    $result=Get-ClaudeProbeAssessment $w $t
    Assert-ProbeResult ($result.web -eq 'risk') "$step response outranks network review"
}
foreach($field in 'tcpConnect','tcpSend','udpSend'){
    $t=New-TraceFixture
    $t.processes[1].$field=1
    $result=Get-ClaudeProbeAssessment $web $t
    Assert-ProbeResult ($result.web -in 'review','risk' -and $result.dns -ne 'pass') "$field outbound traffic blocks"
}
foreach($index in 1,3,5){
    $t=New-TraceFixture
    $t.names[$index].events=1
    $result=Get-ClaudeProbeAssessment $web $t
    $expected=if($index -eq 1){'review','risk'}else{'unknown','review','risk'}
    Assert-ProbeResult ($result.dns -in $expected) "DNS event at index $index does not pass"
}

$dir=Join-Path ([IO.Path]::GetTempPath()) ('ClaudeProbeTest-'+[guid]::NewGuid().ToString('N'))
$path=Join-Path $dir 'fixture.json'
try{
    $report=New-ProbeReport
    Set-ClaudeProbeFindings $report $path
    Assert-ProbeResult ($report.checks[0].status -eq 'unknown') 'absent file'
    foreach($code in -2147024809,-2147024891,1){
        $cause=switch($code){-2147024809 {'trace-arguments'} -2147024891 {'trace-access'} default {'trace-start'}}
        $miss=Get-ClaudeProbeAssessment $null ([pscustomobject]@{status='starting-failed';startCode=$code})
        Assert-ProbeResult ($miss.web -eq 'unknown' -and $miss.dns -eq 'unknown' -and $miss.issue -eq $cause) "monitor start failed $code"
        Save-ClaudeProbeFindings $report $miss $path
        $report=New-ProbeReport
        Set-ClaudeProbeFindings $report $path
        Assert-ProbeResult ($report.checks[0].summary.Contains((Get-ClaudeProbeIssueText $cause)) -and $report.checks[1].status -eq 'unknown') "show diagnostic $cause"
    }
    $report=New-ProbeReport
    $miss.issue='private-test-data'
    Save-ClaudeProbeFindings $report $miss $path
    Assert-ProbeResult (-not [IO.File]::ReadAllText($path).Contains('private-test-data')) 'only recognized issue codes are retained'
    Save-ClaudeProbeFindings $report $red $path
    Set-ClaudeProbeFindings $report $path
    Assert-ProbeResult ($report.checks[0].status -eq 'risk' -and $report.checks[0].source -eq 'probe') 'red survives persistence'
    $report=New-ProbeReport
    Save-ClaudeProbeFindings $report $good $path
    Set-ClaudeProbeFindings $report $path
    Assert-ProbeResult (@($report.checks | Where-Object {$_.source -eq 'probe' -and $_.automated -and $_.status -eq 'pass'}).Count -eq 2 -and
        $report.checks[2].source -eq 'manual') 'second write succeeds and affects only the two matching probes'
    $saved=[IO.File]::ReadAllText($path)
    Assert-ProbeResult ($saved -notmatch 'pids|processes|example\.com|example\.org|firefox\.exe') 'no raw fixture data persisted'
    foreach($days in 1,31,370){
        $data=$saved | ConvertFrom-Json
        $data.utc=[DateTimeOffset]::UtcNow.AddDays(-$days).ToUnixTimeSeconds()
        $stamp=[DateTimeOffset]::FromUnixTimeSeconds($data.utc).ToLocalTime().ToString('yyyy-MM-dd HH:mm')
        $old=$data | ConvertTo-Json -Depth 6 -Compress
        [IO.File]::WriteAllText($path,$old)
        $report=New-ProbeReport
        Set-ClaudeProbeFindings $report $path
        foreach($check in $report.checks[0..1]){
            Assert-ProbeResult ($check.status -eq 'pass' -and $check.source -eq 'probe' -and
                $check.automated -and $check.summary.Contains("上次实测 $stamp") -and
                $check.evidence[0] -match '实测当时' -and $check.evidence[0] -notmatch '24 小时') "$days day old $($check.id) presented only as past evidence"
        }
        Assert-ProbeResult ([IO.File]::ReadAllText($path) -ceq $old) 'reuse never renews test time'
        $report=New-ProbeReport
        $report.checks[1].confirmationKey='e'*64
        Set-ClaudeProbeFindings $report $path
        Assert-ProbeResult (-not @($report.checks | Where-Object status -eq 'pass').Count) 'changed environment invalidates old web and DNS results'
    }
    [IO.File]::WriteAllText($path,$saved)
    $report=New-ProbeReport
    $report.checks[0].status='review'
    $report.checks[1].status='risk'
    Set-ClaudeProbeFindings $report $path
    Assert-ProbeResult ($report.checks[0].status -eq 'review' -and $report.checks[1].status -eq 'risk') 'a saved pass cannot override active findings'
    foreach($i in 0,1){
        $report=New-ProbeReport
        $report.checks[$i].confirmationKey='d'*64
        Set-ClaudeProbeFindings $report $path
        Assert-ProbeResult ($report.checks[$i].status -eq 'unknown') "key $i mismatch"
        Assert-ProbeResult (-not @($report.checks | Where-Object status -eq 'pass').Count) "unpaired evidence $i"
        Assert-ProbeResult ($report.checks[$i].summary -match '不匹配') "explain why key $i expired"
        $report.checks[$i].confirmationKey=''
        $blocked=$false
        try{Save-ClaudeProbeFindings $report $good $path}catch{$blocked=$true}
        Assert-ProbeResult ($blocked -and [IO.File]::ReadAllText($path) -eq $saved) "key $i missing prevents save"
    }
    foreach($case in ([ordered]@{
        'zero timestamp'={$data.utc=0}
        'negative timestamp'={$data.utc=-1}
        'future timestamp'={$data.utc=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()+3600}
        'invalid timestamp'={$data.utc=@($data.utc)}
        'unsupported format'={$data.schema=100}
        'different profile'={$data.profile='d'*64}
        'failed trace'={$data.traceOk=$false}
        'mistyped trace result'={$data.traceOk='true'}
        'incomplete DNS record'={$data.PSObject.Properties.Remove('dns')}
        'conflicting failure reason'={$data.issue='baseline'}
        'unsupported DNS status'={$data.dns='safe'}
        'damaged binding'={$data.dnsKey+="`n"}
        'DNS success with web failure'={$data.web='review'}
        'invalid result'={$data.dns='safe';$data.web='safe'}
    }).GetEnumerator()){
        $data=$saved | ConvertFrom-Json
        . $case.Value
        [IO.File]::WriteAllText($path,($data | ConvertTo-Json -Depth 6 -Compress))
        $report=New-ProbeReport
        Set-ClaudeProbeFindings $report $path
        Assert-ProbeResult (-not @($report.checks | Where-Object status -eq 'pass').Count) "stored $($case.Key)"
        if($case.Key -eq 'future timestamp'){Assert-ProbeResult ($report.checks[0].summary -match '系统时间') 'future time explained'}
        if($case.Key -eq 'different profile'){Assert-ProbeResult ($report.checks[1].summary -match '不同') 'profile change displayed'}
    }
    foreach($bad in 'invalid',('['+$saved+']'),($saved+(' '*4097))){
        [IO.File]::WriteAllText($path,$bad)
        $report=New-ProbeReport
        Set-ClaudeProbeFindings $report $path
        Assert-ProbeResult (-not @($report.checks | Where-Object status -eq 'pass').Count) 'malformed or oversized record'
    }
}finally{
    if([IO.File]::Exists($path)){[IO.File]::Delete($path)}
    if([IO.Directory]::Exists($dir)){[IO.Directory]::Delete($dir)}
}
