#Requires -Version 5.1
# Settings and a short-lived local status for the dashboard. Reading either
# never starts a watcher, opens a page, or initiates a network request.
function Get-ClaudeWatchFile([ValidateSet('settings','status')][string]$Name) {
    return [IO.Path]::Combine([Environment]::GetFolderPath('LocalApplicationData'),'ClaudeSafety','Guard',"$Name.json")
}

function Read-ClaudeWatchFile([string]$Name) {
    $path=Get-ClaudeWatchFile $Name
    $item=Get-Item -LiteralPath $path -Force -ErrorAction Stop
    if($item -isnot [IO.FileInfo] -or $item.Length -gt 1024 -or
       ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
       ($item.Directory.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
       ($item.Directory.Parent.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw '状态文件异常。'}
    $raw=[IO.File]::ReadAllText($path)
    if(-not $raw.TrimStart().StartsWith('{')){throw '格式错误。'}
    $doc=ConvertFrom-Json -InputObject $raw -ErrorAction Stop
    if($doc.schema -isnot [int] -and $doc.schema -isnot [long] -or $doc.schema -ne 1){throw '版本不符。'}
    return $doc
}

function Get-ClaudeWatchMode {
    try{
        if(-not (Test-Path -LiteralPath (Get-ClaudeWatchFile settings) -ErrorAction Stop)){return 'off'}
        $doc=Read-ClaudeWatchFile settings
        if($doc.enabled -isnot [bool]){return 'invalid'}
        if($doc.enabled){return 'on'}
        return 'off'
    }catch{return 'invalid'}
}

function Set-ClaudeWatchMode([bool]$Enabled) {
    Write-ClaudePrivateState (Get-ClaudeWatchFile settings) ([ordered]@{schema=1;enabled=$Enabled})
    $expected=if($Enabled){'on'}else{'off'}
    if((Get-ClaudeWatchMode) -ne $expected){throw '无法确认断线关窗设置，请核对文件权限。'}
}

# Shared with the interactive disconnect test. Every launcher that can open
# Firefox takes this lock; read-only preflight is also used by the lock holder.
function New-ClaudeSafeSessionLock {
    return [Threading.Mutex]::new($false,'Local\ClaudeSafeSessionWatch')
}

function Write-ClaudeWatchStatus($Target,[string]$Phase) {
    $now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    $watcher=[Diagnostics.Process]::GetCurrentProcess()
    try{
        $data=[ordered]@{schema=1;utc=$now;phase=$Phase;watcher=$PID;watchStart=$watcher.StartTime.ToUniversalTime().Ticks
            browser=$Target.ProcessId;browserStart=$Target.StartTimeUtc.Ticks}
        Write-ClaudePrivateState (Get-ClaudeWatchFile status) $data
    }finally{$watcher.Dispose()}
}

function Get-ClaudeWatchAudit($Entry,[string]$Session) {
    $mode=Get-ClaudeWatchMode
    $status='info'
    $proof=$null
    $summary='未启用自动关窗。安心灯仍会在发现代理端口消失时提醒。'
    if($mode -eq 'invalid'){$status='review';$summary='无法读取关窗设置。请重新设置后复查。'}
    elseif($mode -eq 'off' -and $Session -eq 'pass'){
        $status='unknown';$summary='当前专用窗口未启用自动关窗。若断线，请手动关闭专用 Firefox。'
    }
    elseif($mode -eq 'on'){
        $summary='已开启，等待从「Claude 安心使用」启动专用窗口。'
        if(-not $Entry.Valid -or $Session -in 'unknown','review'){
            $status='unknown';$summary='已开启，无法核实当前专用窗口，请核对启动入口。'
        }elseif($Session -eq 'pass'){
            $status='unknown';$summary='已开启，尚未确认本窗口正在受监控。请保存工作，退出专用窗口再从「Claude 安心使用」打开。'
            try{
                $state=Read-ClaudeWatchFile status
                foreach($key in 'utc','watcher','watchStart','browser','browserStart'){
                    if(($state.$key -isnot [int] -and $state.$key -isnot [long]) -or $state.$key -le 0){throw 'Identity'}
                }
                if($state.phase -isnot [string]){throw 'Phase'}
                $age=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()-[long]$state.utc
                if($age -lt 0 -or $age -gt 15){throw 'Stale'}
                $process=[Diagnostics.Process]::GetProcessById([int]$state.watcher)
                try{
                    if($process.ProcessName -notin 'powershell','pwsh' -or $process.HasExited -or
                       $process.StartTime.ToUniversalTime().Ticks -ne $state.watchStart){throw 'Watcher'}
                }finally{$process.Dispose()}
                $target=Get-ClaudeSafeTarget -FirefoxPath $Entry.FirefoxPath -ProfilePath $Entry.ProfilePath
                if(-not $target -or $state.browser -ne $target.ProcessId -or $state.browserStart -ne $target.StartTimeUtc.Ticks){throw 'Target'}
                if($state.phase -ceq 'watching'){
                    $status='pass';$summary='本次复查已核实专用窗口正在受监控。断线时会请求正常关闭。'
                    $proof=$state
                }elseif($state.phase -ceq 'degraded'){
                    $summary='监控未能取得完整结果。请暂缓使用，手动关闭专用窗口并检查连接。'
                }elseif($state.phase -ceq 'waiting'){
                    $proof=$state
                    $summary='本机端口仍在监控，上游检测暂未通过。'
                }elseif($state.phase -ceq 'closing'){
                    $status='review';$summary='检测到连接异常，已触发关窗流程。如有提示，请手动处理。'
                }
            }catch{}
        }
    }
    return [pscustomobject]@{Status=$status;Summary=$summary;Proof=$proof}
}

# The original owner is pinned after full firewall and DigiLink verification.
function Get-ClaudeWatchRoute($Entry,$Launch) {
    if(-not $Entry.Valid -or $Launch.Status -ne 'pass' -or $Launch.Firewall -ne 'pass' -or
       $Launch.Proxy -ne 'pass' -or (Get-ClaudeFirewallState).Status -ne 'pass'){
        throw '自动关窗要求 Windows 防火墙、Firefox 规则及 DigiLink 全部通过。'
    }
    $port=[int]$Launch.Port
    $rows=@(Get-ClaudeSafeListenerRows -Port $port)
    $listener=Get-ClaudeProxyListener -Port $port -Listeners $rows -DigiLinkPath $Entry.DigiLinkPath
    if($listener.Status -ne 'pass'){throw '无法确认 DigiLink 监听程序。'}
    $owner=[Diagnostics.Process]::GetProcessById($listener.ProcessId)
    try{
        if($owner.HasExited -or $owner.MainModule.FileName -ne $listener.Path){throw 'DigiLink 进程已变化。'}
        $route=@{Port=$port;OwnerId=[int]$listener.ProcessId;StartTimeUtc=$owner.StartTime.ToUniversalTime()}
    }finally{$owner.Dispose()}
    if((Test-ClaudeSafeListener @route) -cne 'ready'){throw 'DigiLink 端口已变化，未开始监控。'}
    return $route
}

# Run TLS on a separate runspace. A slow response must never hold up local
# loss detection. The runspace has a single request in flight at most.
function New-ClaudeWatchWorker($Route) {
    $worker=[powershell]::Create()
    try{
        $null=$worker.AddScript({
            param($Directory,$Binding)
            $ErrorActionPreference='Stop'
            . (Join-Path $Directory 'ClaudeSafeListener.ps1')
            . (Join-Path $Directory 'ClaudeSafeHeartbeat.ps1')
            Invoke-ClaudeSafeHeartbeat @Binding -TimeoutMs 3000
        }.ToString()).AddArgument($PSScriptRoot).AddArgument($Route)
        return $worker
    }catch{$worker.Dispose();throw}
}

function Receive-ClaudeWatchHeartbeat($Worker,$Pending) {
    try{
        $answer=@($Worker.EndInvoke($Pending))
        if($answer.Count -eq 1 -and -not $Worker.HadErrors -and $answer[0] -cin 'reachable','failed'){return [string]$answer[0]}
    }catch{}
    return 'unknown'
}

function Test-ClaudeWatchBaseline($Worker) {
    $pending=$Worker.BeginInvoke()
    if(-not $pending.AsyncWaitHandle.WaitOne(10000)){return $false}
    return (Receive-ClaudeWatchHeartbeat $Worker $pending) -ceq 'reachable'
}

function Get-ClaudeWatchDecision([string]$Local,[string]$Heartbeat,[int]$Failures) {
    if($Local -ceq 'lost'){return 'local'}
    if($Local -cne 'ready'){return 'unknown'}
    if($Heartbeat -ceq 'failed' -and $Failures -ge 3){return 'upstream'}
    if($Heartbeat -ceq 'reachable'){return 'watching'}
    return 'waiting'
}

function Show-ClaudeWatchNotice([string]$Text) {
    $popup=New-Object -ComObject WScript.Shell
    [void]$popup.Popup($Text,20,'ClaudeSafe · 断线自动关窗',(48 -bor 4096 -bor 65536))
}

function Start-ClaudeWatchWarning {
    # A monitor fault must not stop the still functioning listener or make it
    # wait on the user. At most one such notice per dedicated session.
    $job=[powershell]::Create()
    try{
        $null=$job.AddScript({
            $popup=New-Object -ComObject WScript.Shell
            [void]$popup.Popup('部分断线监控暂时不可用。请先手动关闭专用窗口，核对网络和安心灯。',12,'ClaudeSafe · 请复查',(48 -bor 4096 -bor 65536))
        }.ToString())
        $null=$job.BeginInvoke()
        return $job
    }catch{$job.Dispose()}
}

function Invoke-ClaudeWatchClose($Target,[string]$Cause) {
    $why=if($Cause -eq 'local'){'DigiLink 本机端口已消失或监听进程已变化。'}else{'经 DigiLink 连接 Cloudflare 连续失败 3 次，也可能是检测站故障。'}
    # Retry only if enumeration succeeded and there was no window yet. Every
    # attempt rechecks the original identity. Never dismiss a prompt, resend
    # WM_CLOSE after a partial delivery, or rebind to another process.
    $retryClock=New-ClaudeWatchClock
    $started=$retryClock.ElapsedMilliseconds
    do{
        $mode=Get-ClaudeWatchMode
        if($mode -eq 'off'){return}
        if($mode -ne 'on'){throw '无法核实自动关窗授权。'}
        $result=Request-ClaudeSafeClose -Target $Target
        if($result -ne 'pending' -or ($retryClock.ElapsedMilliseconds-$started) -ge 10000){break}
        Start-Sleep -Milliseconds 250
    }while($true)
    if($result -eq 'gone' -and (Get-ClaudeFirefoxSession $Target.ProfilePath) -in 'idle','other'){return}
    if($result -eq 'requested'){
        for($n=0;$n -lt 12;$n++){
            Start-Sleep -Milliseconds 250
            if(-not (Test-ClaudeSafeTargetAlive $Target)){break}
        }
    }
    if(-not (Test-ClaudeSafeTargetAlive $Target) -and (Get-ClaudeFirefoxSession $Target.ProfilePath) -in 'idle','other'){
        Show-ClaudeWatchNotice ($why+' 已关闭本次专用窗口。请检查连接，恢复后从「Claude 安心使用」手动重开。')
    }else{
        Show-ClaudeWatchNotice ($why+' 未确认专用窗口完全退出，请立即手动关闭并处理保存提示。已停止本次监控，不会强制结束进程。')
    }
}

function Start-ClaudeWatchLoop($Target,$Route,$Worker) {
    $health=@{notice=$null;warned=$false}
    try{Invoke-ClaudeWatchSamples $Target $Route $Worker $health}
    finally{if($health.notice){$health.notice.Dispose()}}
}

function Invoke-ClaudeWatchSamples($Target,$Route,$Worker,$Health) {
    $timer=New-ClaudeWatchClock
    $pending=$null;$nextProbe=5000;$nextWrite=0;$failures=0;$uncertain=0;$localErrors=0;$writeErrors=0
    $sample='reachable';$previous=''
    while(Test-ClaudeSafeTargetAlive $Target){
        $mode=Get-ClaudeWatchMode
        if($mode -eq 'off'){return}
        if($mode -ne 'on'){throw '无法核实自动关窗授权。'}
        $now=$timer.ElapsedMilliseconds
        $local=Test-ClaudeSafeListener @Route
        if($local -ceq 'ready'){
            $localErrors=0
            if($pending -and $pending.IsCompleted){
                $sample=Receive-ClaudeWatchHeartbeat $Worker $pending
                $pending=$null
                if($sample -ceq 'failed'){$failures++}else{$failures=0}
                if($sample -ceq 'unknown'){$uncertain++}else{$uncertain=0}
            }
            if($pending -and $now -gt ($nextProbe+5000)){
                $failures=0;$sample='unknown';$uncertain=3
            }
        }else{
            $localErrors++;$failures=0;$sample='unknown'
        }
        $action=Get-ClaudeWatchDecision $local $sample $failures
        if($action -in 'local','upstream'){
            try{Write-ClaudeWatchStatus $Target 'closing'}catch{}
            Invoke-ClaudeWatchClose $Target $action
            return
        }
        if($action -eq 'unknown' -or $uncertain -ge 3){$action='degraded'}
        if($now -ge $nextWrite -or $previous -ne $action){
            try{Write-ClaudeWatchStatus $Target $action;$writeErrors=0}catch{$writeErrors++}
            $previous=$action;$nextWrite=$now+5000
        }
        if(-not $Health.warned -and ($localErrors -ge 3 -or $uncertain -ge 3 -or $writeErrors -ge 2)){
            $Health.warned=$true
            try{$Health.notice=Start-ClaudeWatchWarning}catch{}
        }
        if($local -ceq 'ready' -and $now -ge $nextProbe -and -not $pending){
            try{$pending=$Worker.BeginInvoke()}catch{$sample='unknown';$failures=0;$uncertain++}
            $nextProbe=[math]::Max([long]($nextProbe+5000),[long]($now+4000))
        }
        Start-Sleep -Milliseconds 950
    }
    if((Get-ClaudeFirefoxSession $Target.ProfilePath) -notin 'idle','other'){
        Start-Sleep -Milliseconds 800
        if((Get-ClaudeFirefoxSession $Target.ProfilePath) -notin 'idle','other'){throw '专用窗口已变化。'}
    }
}

function New-ClaudeWatchClock {return [Diagnostics.Stopwatch]::StartNew()}
