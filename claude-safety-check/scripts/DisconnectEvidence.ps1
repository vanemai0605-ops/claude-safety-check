#Requires -Version 5.1
# Only a local, bounded read. This module never starts tests or changes network settings.
function Get-ClaudeProbePath {
    return [IO.Path]::Combine([Environment]::GetFolderPath('LocalApplicationData'),'ClaudeSafety','Tests','last-disconnect.json')
}

# Use fixed messages and never surface raw ETW diagnostics, paths or event data.
function Get-ClaudeProbeIssue($Probe,$Trace){
    if($Trace.status -eq 'starting-failed'){
        switch([string]$Trace.startCode){
            '-2147024809' {return 'trace-arguments'}
            '-2147024891' {return 'trace-access'}
            default {return 'trace-start'}
        }
    }
    if($Probe.cancel -eq 'trace-not-started'){return 'trace-start'}
    if($Trace.timeout -eq $true){return 'trace-timeout'}
    if($Probe.cancel -eq 'baseline' -or $Probe.steps.before -in 'timeout','failed'){return 'baseline'}
    if($Probe.cancel -eq 'port-state-unknown'){return 'port-state-unknown'}
    if($Probe.cancel -eq 'no-confirmed-port-closure'){return 'still-listening'}
    if($Probe.cancel -eq 'port-reopened-early'){return 'reopened-early'}
    if($Probe.cancel -eq 'reconnect-not-observed' -or $Probe.steps.after -in 'timeout','failed'){return 'recovery'}
    if($Probe.cancel){return 'cancelled'}
    if($Probe.incomplete){return 'browser'}
    if($Trace.status -ne 'complete' -or $Trace.nearLimit -or $Trace.decodeErrors){return 'trace-incomplete'}
    if($Probe.steps.down_site -eq 'timeout' -or $Probe.steps.down_dns -eq 'timeout'){return 'web-timeout'}
    return ''
}

function Get-ClaudeProbeIssueText([string]$Issue) {
    switch($Issue){
        'trace-arguments' {return 'Windows 拒绝了采样参数。请更新安心灯后重试，保持 DigiLink 连接。'}
        'trace-access' {return 'Windows 拒绝了采样权限。请保持 DigiLink 连接，检查管理员授权和系统策略。'}
        'trace-start' {return 'Windows 事件采样未启动，尚未测试网页和 DNS。请保持 DigiLink 连接，核对管理员授权。'}
        'trace-timeout' {return '等待测试完成超时，请先恢复 DigiLink 再重试。'}
        'baseline' {return '断开前未能访问测试页，请保持 DigiLink 连接，检查示例网站是否可访问。'}
        'port-state-unknown' {return '无法确认本机端口是否关闭，本轮不算通过。请先恢复 DigiLink。'}
        'still-listening' {return '未确认本地代理端口关闭。请核对 DigiLink 的断开方式。'}
        'reopened-early' {return '采样结束前代理已恢复，本轮无法判断。'}
        'recovery' {return '未确认重连后能恢复访问。请先检查 DigiLink。'}
        'cancelled' {return '本轮取消或步骤顺序异常。请确认 DigiLink 已恢复。'}
        'browser' {return '临时 Firefox 未跑完测试。请确认 DigiLink 已恢复。'}
        'web-timeout' {return '断线时测试请求超时，无法确认是否被阻止。'}
        'trace-incomplete' {return 'Windows 事件记录不完整，本轮无法验证。'}
        default {return ''}
    }
}

function Get-ClaudeProbeAssessment($Probe,$Trace) {
    $state=[ordered]@{issue=(Get-ClaudeProbeIssue $Probe $Trace);web='unknown';dns='unknown';traceOk=$false;remote=0;dnsEvents=0;responded=$false}
    if($null -eq $Probe){return [pscustomobject]$state}
    $closed=($Probe.actualPortClosed -is [bool] -and $Probe.actualPortClosed)
    # A missing recovery step prevents a pass but cannot undo an observation
    # made while the port was confirmed closed before and after the request.
    foreach($step in 'down_site','down_dns'){
        $confirmed=$Probe.($step+'Closed')
        if($closed -and $confirmed -is [bool] -and $confirmed -and
           $Probe.steps.$step -is [string] -and $Probe.steps.$step -ceq 'response'){$state.responded=$true}
    }
    if($state.responded){$state.web='risk'}
    if(($Probe.cacheControlCode -isnot [int] -and $Probe.cacheControlCode -isnot [long]) -or $Probe.cacheControlCode -notin 9501,9701,9003){return [pscustomobject]$state}
    $valid=$closed -and $Probe.steps.before -ceq 'response' -and $Probe.steps.after -ceq 'response' -and
        $Probe.steps.down_site -ceq 'failed' -and $Probe.steps.down_dns -ceq 'failed' -and
        -not $Probe.incomplete -and -not $Probe.cancel
    foreach($field in 'before','after','down_site','down_dns'){
        if($Probe.steps.$field -isnot [string]){$valid=$false}
    }
    foreach($field in 'trace','portReopened','down_siteClosed','down_dnsClosed'){
        if($Probe.$field -isnot [bool] -or -not $Probe.$field){$valid=$false}
    }
    foreach($field in 'timeout','nearLimit','stopped','cleaned'){
        if($Trace.$field -isnot [bool]){return [pscustomobject]$state}
    }
    foreach($field in 'decodeErrors','networkEvents','namedDnsEvents'){
        if($Trace.$field -isnot [int] -and $Trace.$field -isnot [long]){return [pscustomobject]$state}
    }
    if($null -eq $Trace -or $Trace.status -isnot [string] -or $Trace.status -ne 'complete' -or $Trace.timeout -ne $false -or
        $Trace.nearLimit -ne $false -or $Trace.stopped -ne $true -or $Trace.cleaned -ne $true -or
        $Trace.decodeErrors -ne 0 -or $Trace.networkEvents -le 0 -or $Trace.namedDnsEvents -le 0 -or
        @($Trace.names).Count -ne 6 -or $Trace.names[0].events -le 0 -or
        @($Probe.pids.live).Count -lt 2 -or @($Trace.processes).Count -ne @($Probe.pids.live).Count){
        return [pscustomobject]$state
    }
    $ids=@($Probe.pids.live | Sort-Object -Unique)
    if($ids.Count -ne @($Probe.pids.live).Count -or $ids.Count -gt 256){return [pscustomobject]$state}
    foreach($number in @($ids)+@($Trace.processes.pid)){
        if(($number -isnot [int] -and $number -isnot [long]) -or $number -lt 1){return [pscustomobject]$state}
    }
    if(Compare-Object @($Probe.pids.live|Sort-Object -Unique) @($Trace.processes.pid|Sort-Object -Unique)){return [pscustomobject]$state}
    $local=0
    foreach($row in $Trace.processes){
        foreach($field in 'tcpConnect','tcpSend','udpSend','loopback','unknown'){
            if($row.$field -isnot [int] -and $row.$field -isnot [long]){return [pscustomobject]$state}
            if($row.$field -lt 0){return [pscustomobject]$state}
        }
        if($row.unknown){return [pscustomobject]$state}
        $local+=$row.loopback
        $state.remote+=($row.tcpConnect+$row.tcpSend+$row.udpSend)
    }
    if($local -le 0){return [pscustomobject]$state}
    foreach($i in 0..5){
        $n=$Trace.names[$i]
        if(($n.index -isnot [int] -and $n.index -isnot [long]) -or $n.index -ne $i -or ($n.events -isnot [int] -and $n.events -isnot [long]) -or $n.events -lt 0){return [pscustomobject]$state}
    }
    $state.traceOk=$true
    # Index 1 is a random host unique to the port-down phase. Index 3 is
    # used again after recovery, so unrelated matches there stay inconclusive.
    $state.dnsEvents=$Trace.names[1].events
    if($state.remote -gt 0 -and $closed -and -not $state.responded){$state.web='review'}
    if($state.dnsEvents -gt 0 -and $closed){$state.dns='review'}
    if($valid -and $state.remote -eq 0){
        $state.web='pass'
        if($state.dnsEvents -eq 0 -and $Trace.names[3].events -eq 0 -and $Trace.names[5].events -eq 0){$state.dns='pass'}
    }
    return [pscustomobject]$state
}

function Get-ClaudeProbeWarning($Assessment) {
    $warning=''
    if($Assessment.web -ceq 'risk'){$warning='代理端口关闭时仍收到网页响应。'}
    elseif($Assessment.web -ceq 'review'){$warning='测试期间观察到临时 Firefox 对外通信，需核对。'}
    if($Assessment.dns -in 'risk','review'){$warning+='Windows 记录了断线测试域名的 DNS 事件，需核对。'}
    return $warning
}

function Save-ClaudeProbeFindings($Report,$Assessment,[string]$Path=(Get-ClaudeProbePath),[switch]$BeforeRecovery) {
    $kill=@($Report.checks | Where-Object id -eq 'kill-switch')
    $dns=@($Report.checks | Where-Object id -eq 'dns-disconnect-test')
    if($kill.Count -ne 1 -or $dns.Count -ne 1 -or $Report.profileId -notmatch '^[a-f0-9]{64}$' -or
       $kill[0].confirmationKey -notmatch '^[a-f0-9]{64}$' -or $dns[0].confirmationKey -notmatch '^[a-f0-9]{64}$'){
        throw '没有可绑定的当前环境，未保存为通过。'
    }
    $record=[ordered]@{
        schema=1; utc=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds(); profile=$Report.profileId
        webKey=$kill[0].confirmationKey;dnsKey=$dns[0].confirmationKey
        issue=if($Assessment.issue -is [string] -and (Get-ClaudeProbeIssueText $Assessment.issue)){$Assessment.issue}else{''}
        web=$Assessment.web;dns=$Assessment.dns;traceOk=$Assessment.traceOk
    }
    # Until the post-test binding is checked, persist only adverse findings.
    # In particular a DNS alert must not bring along a tentative web pass.
    if($BeforeRecovery){
        foreach($field in 'web','dns'){
            if($record[$field] -notin 'risk','review'){$record[$field]='unknown'}
        }
        $record.traceOk=$false
        if(-not $record.issue){$record.issue='recovery'}
    }
    $dir=[IO.Path]::GetDirectoryName($Path)
    $null=[IO.Directory]::CreateDirectory($dir)
    foreach($p in $dir,([IO.Path]::GetDirectoryName($dir)),$Path){
        if((Test-Path -LiteralPath $p) -and ([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint)){throw '实测结果目录异常。'}
    }
    $temp=Join-Path $dir ([guid]::NewGuid().ToString('N')+'.tmp')
    try{
        $record|ConvertTo-Json -Compress|Out-File -LiteralPath $temp -Encoding ascii -NoClobber
        if([IO.File]::Exists($Path)){
            # A reader or indexer may briefly hold the file during refresh.
            for($attempt=1; $attempt -le 4; $attempt++){
                if([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint){throw '实测结果路径异常。'}
                try{[IO.File]::Replace($temp,$Path,[NullString]::Value);break}
                catch [IO.IOException]{
                    if($attempt -eq 4 -or -not [IO.File]::Exists($temp)){throw}
                    Start-Sleep -Milliseconds (100*$attempt)
                }
            }
        }else{[IO.File]::Move($temp,$Path)}
    }finally{if([IO.File]::Exists($temp)){[IO.File]::Delete($temp)}}
}

function Set-ClaudeProbeFindings($Report,[string]$Path=(Get-ClaudeProbePath)) {
    if(-not [IO.File]::Exists($Path)){return}
    try{
        $file=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if($file.Length -gt 4096 -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Bad evidence file'}
        $raw=[IO.File]::ReadAllText($Path)
        if(-not $raw.TrimStart().StartsWith('{')){return}
        $r=ConvertFrom-Json -InputObject $raw -ErrorAction Stop
        if(($r.utc -isnot [int] -and $r.utc -isnot [long]) -or $r.profile -isnot [string] -or $r.web -isnot [string] -or
           ($r.schema -isnot [int] -and $r.schema -isnot [long])){return}
        if($r.schema -ne 1){return}
        $now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        # The record describes a past controlled outage, not a live connectivity
        # check. Keep its original timestamp and require both environment keys.
        $reason=if($r.profile -cnotmatch '\A[a-f0-9]{64}\z' -or $r.profile -cne $Report.profileId){'原记录来自不同的浏览器配置，请重新实测。'}
            elseif($r.utc -le 0){'原记录缺少有效的实测时间，请重新实测。'}
            elseif($r.utc -gt $now){'原记录的时间比现在晚，请先核对系统时间。'}
        if($reason){
            foreach($item in $Report.checks){
                if($item.id -in 'kill-switch','dns-disconnect-test' -and $item.status -eq 'unknown'){$item.summary=$reason}
            }
            return
        }
        $message=if($r.issue -is [string]){Get-ClaudeProbeIssueText $r.issue}else{''}
        $stamp=[DateTimeOffset]::FromUnixTimeSeconds([long]$r.utc).ToLocalTime().ToString('yyyy-MM-dd HH:mm')
        $webCheck=@($Report.checks|Where-Object id -eq 'kill-switch')
        $dnsCheck=@($Report.checks|Where-Object id -eq 'dns-disconnect-test')
        $pair=$webCheck.Count -eq 1 -and $dnsCheck.Count -eq 1 -and
            $r.webKey -is [string] -and $r.dnsKey -is [string] -and
            $r.webKey -cmatch '\A[0-9a-f]{64}\z' -and $r.dnsKey -cmatch '\A[0-9a-f]{64}\z' -and
            $r.webKey -ceq $webCheck[0].confirmationKey -and $r.dnsKey -ceq $dnsCheck[0].confirmationKey -and
            $webCheck[0].status -notin 'review','risk' -and $dnsCheck[0].status -notin 'review','risk'
        $canPass=$pair -and $r.traceOk -is [bool] -and $r.traceOk -and $r.web -ceq 'pass' -and
            $r.dns -is [string] -and $r.dns -cin 'pass','review','risk','unknown' -and
            $r.issue -is [string] -and $r.issue.Length -eq 0
        $warning=Get-ClaudeProbeWarning $r
        foreach($check in $Report.checks){
            if($check.status -in 'risk','review' -or $check.id -notin 'kill-switch','dns-disconnect-test'){continue}
            $web=$check.id -eq 'kill-switch'
            $key=if($web){$r.webKey}else{$r.dnsKey}
            $status=if($web){$r.web}else{$r.dns}
            $bound=$key -is [string] -and $key -cmatch '\A[a-f0-9]{64}\z' -and $check.confirmationKey -ceq $key
            if(-not $bound -or (-not $pair -and $status -notin 'risk','review')){
                if($check.status -eq 'unknown'){
                    $check.summary=if($check.confirmationKey -notmatch '\A[a-f0-9]{64}\z'){'缺少当前环境信息，不能沿用原记录。请检查 DigiLink 和防火墙。'}
                        else{'原记录与当前网络、程序或保护设置不匹配，请重新实测。'}
                    if($warning){$check.summary="上次实测 $stamp · $warning 当前环境未验证。"+$check.summary}
                }
                continue
            }
            if($status -isnot [string] -or $status -notin 'pass','risk','review','unknown'){continue}
            if($status -eq 'pass' -and -not $canPass){continue}
            $check.status=$status; $check.automated=$true; $check.source='probe'
            $result=if($status -eq 'unknown' -and $message){$message}
                elseif($status -eq 'unknown'){'测试未完成或证据不足，请重新测试。'}
                elseif($status -ne 'pass'){"$warning$message"}
                elseif($web){'临时 Firefox 断开后打不开测试页，重连后恢复，未观察到对外发送。'}
                else{'Windows DNS 跟踪未见测试域名，不能代表代理上游解析路径。'}
            $check.summary="上次实测 $stamp · $result"
            $check.evidence=@('仅反映实测当时的环境和结果，不能保证当前断线保护有效。')
            $check.remediation='更改节点、代理模式、浏览器或网络环境后请重新实测。'
        }
    }catch{return}
}
