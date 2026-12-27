#Requires -Version 5.1
[CmdletBinding()]
param([string]$ConfigPath,[string]$PythonPath,[switch]$Preview,[switch]$FromDashboard,[switch]$ChatOnly)

$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'FirefoxGuard.ps1')
. (Join-Path $PSScriptRoot 'DisconnectEvidence.ps1')
$collector=Join-Path $PSScriptRoot 'Collect-ClaudeSafety.ps1'
$guide=Join-Path $PSScriptRoot 'probe\guide_digilink_test.py'
$trace=Join-Path $PSScriptRoot 'probe\Measure-ClaudeSafeTrace.ps1'
$work=$null
$ui=$null
$monitor=$null
$guardLock=$null
$held=$false
$watchLock=$null
$exclusive=$false

function Get-DisconnectContext {
    $entry=Get-ClaudeFirefoxShortcutStatus
    if(-not $entry.Valid){throw '请先修复 ClaudeSafe 桌面入口。'}
    $report=& $collector -ConfigPath $ConfigPath -ChatOnly:$ChatOnly
    $check=& (Join-Path $PSScriptRoot 'Open-ClaudeSafe.ps1') -CheckOnly -DesktopEntry -RequireFirewall
    if($check.Status -ne 'pass'){throw "启动前检查未通过。$($check.Reason)"}
    if($report.proxyPort -ne $check.Port){throw '专用 Firefox 和检测程序读到的代理端口不同。请核对专用配置。'}
    if($report.listenerPid -le 0){throw '没有核实 DigiLink 本机端口的监听程序。请查看「网络链路 → DigiLink 监听程序」。'}
    foreach($id in 'firewall-coverage','windows-firewall'){
        $item=@($report.checks|Where-Object id -eq $id)
        if($item.Count -ne 1 -or $item[0].status -ne 'pass'){throw '尚未核实 Windows 防火墙或 Firefox 保护规则。请查看「网络链路」中的两项防火墙检查。'}
    }
    foreach($id in 'kill-switch','dns-disconnect-test'){
        $item=@($report.checks|Where-Object id -eq $id)
        if($item.Count -ne 1 -or $item[0].confirmationKey -isnot [string] -or $item[0].confirmationKey -cnotmatch '\A[a-f0-9]{64}\z'){
            $failed=@($report.checks | Where-Object {
                $_.id -in 'firefox-connections','firefox-dns-guard','webrtc','dns','ip-stack','default-routes','proxy-listener','webrtc-runtime' -and
                $_.status -in 'unknown','risk','review'
            } | ForEach-Object {$_.title})
            if($failed.Count){throw ('请先核对安心灯中的「'+($failed -join '」「')+'」。')}
            throw '未读全专用配置、网络或程序版本信息。请保持当前连接，点击「重新检查」后再试。'
        }
    }
    # Run only reviewed settings, never copy saved passwords, cookies or the user's profile.
    $template=[IO.File]::ReadAllText((Join-Path (Split-Path -Parent $PSScriptRoot) 'assets\firefox\user.js')).Replace('__PROXY_PORT__',"$($check.Port)")
    $prefs=[IO.File]::ReadAllText((Join-Path $entry.ProfilePath 'user.js'))
    $a=@($template -split '\r?\n'|ForEach-Object {$_.Trim()}|Where-Object {$_ -and -not $_.StartsWith('//')})
    $b=@($prefs -split '\r?\n'|ForEach-Object {$_.Trim()}|Where-Object {$_ -and -not $_.StartsWith('//')})
    if(($a -join "|") -cne ($b -join "|")){throw '专用 user.js 和测试模板不同，无法用临时浏览器代表当前配置。请先核对差异。'}
    [pscustomobject]@{Report=$report;Firefox=$entry.FirefoxPath;Port=[int]$check.Port}
}

function Read-RunResult([string]$Name) {
    $item=Get-Item -LiteralPath (Join-Path $work $Name) -Force -ErrorAction SilentlyContinue
    if($item -isnot [IO.FileInfo] -or $item.Length -gt 128KB -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){return}
    $json=[IO.File]::ReadAllText($item.FullName)
    if($json.TrimStart().StartsWith('{')){return ConvertFrom-Json -InputObject $json -ErrorAction Stop}
}

function Write-GuideNotice([string]$Message,[switch]$Problem) {
    if($FromDashboard){
        # Do not leave the dashboard locked on a hidden, unbounded dialog.
        $icon=if($Problem){48}else{64}
        $popup=New-Object -ComObject WScript.Shell
        [void]$popup.Popup($Message,15,'ClaudeSafe · 断线实测',($icon -bor 4096 -bor 65536))
    }else{Write-Output $Message}
}

try{
    if([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){
        throw '请用普通用户运行。只有采样器需要临时管理员权限。'
    }
    if(-not $PythonPath){$PythonPath=Join-Path $env:USERPROFILE '.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe'}
    $PythonPath=Resolve-ClaudeLocalPath $PythonPath
    if([IO.Path]::GetFileName($PythonPath) -ne 'python.exe' -or -not [IO.File]::Exists($PythonPath)){
        throw '缺少 Python。请用 -PythonPath 指定可信的 Python 3.10 或更新版本，需带 tkinter。'
    }
    & $PythonPath -I -B -c 'import sys, tkinter; sys.exit(int(sys.version_info < (3,10)))'
    if($LASTEXITCODE -ne 0){throw '需要带 tkinter 的 Python 3.10 或更新版本。'}
    foreach($file in $guide,$trace,(Join-Path $PSScriptRoot 'probe\verify_firefox_disconnect.py'),(Join-Path $PSScriptRoot 'probe\browser_network.py')){
        if(-not [IO.File]::Exists($file) -or [IO.File]::GetAttributes($file) -band [IO.FileAttributes]::ReparsePoint){throw '缺少可信的测试组件。'}
    }
    $phase='预检未通过，尚未断网。'
    $before=Get-DisconnectContext
    if($Preview){
        return [pscustomobject]@{Ready=$true;Port=$before.Port;ProfileTemplate='match';Firewall='pass';LiveTest='not-run'}
    }
    $watchLock=[Threading.Mutex]::new($false,'Local\ClaudeSafeSessionWatch')
    try{$exclusive=$watchLock.WaitOne(0)}catch [Threading.AbandonedMutexException]{$exclusive=$true}
    $dedicated=Get-ClaudeFirefoxShortcutStatus
    if(-not $exclusive -or -not $dedicated.Valid -or (Get-ClaudeFirefoxSession $dedicated.ProfilePath) -notin 'idle','other'){
        throw '请先保存工作，退出所有 ClaudeSafe 专用窗口，等关窗监控结束后再做断线实测。'
    }
    $guardLock=[Threading.Mutex]::new($false,'Local\ClaudeSafeDisconnectProbe')
    try{$held=$guardLock.WaitOne(0)}catch [Threading.AbandonedMutexException]{$held=$true}
    if(-not $held){throw '已有一个断线测试在运行。'}
    $parent=[IO.Path]::GetTempPath().TrimEnd('\')
    if($parent -notmatch '^[a-z]:\\' -or [IO.File]::GetAttributes($parent) -band [IO.FileAttributes]::ReparsePoint){throw '请使用本机临时目录。'}
    $work=Join-Path $parent ('ClaudeSafeProbe-'+[guid]::NewGuid().ToString('N'))
    $null=New-Item -Path $work -ItemType Directory -ErrorAction Stop
    @{port=$before.Port;firefox=$before.Firefox}|ConvertTo-Json -Compress|Out-File -LiteralPath (Join-Path $work 'settings.json') -Encoding UTF8 -NoClobber
    $ui=Start-Process -FilePath $PythonPath -ArgumentList ('-B -I "'+$guide+'" "'+$work+'"') -WindowStyle Hidden -PassThru
    $ready=Join-Path $work 'user.ready'
    $done=Join-Path $work 'trace.done'
    $clock=[Diagnostics.Stopwatch]::StartNew()
    while(-not [IO.File]::Exists($ready) -and -not [IO.File]::Exists($done) -and -not $ui.HasExited -and $clock.Elapsed.TotalSeconds -lt 188){Start-Sleep -Milliseconds 150}
    if(-not [IO.File]::Exists($ready) -or [IO.File]::Exists($done)){
        if($ui.HasExited -and $ui.ExitCode -ne 0){throw '测试向导启动失败，未进行测试。'}
        return
    }
    # A failed retry must not leave an older successful result active.
    $phase='本次实测未完成，请确认 DigiLink 已恢复。'
    $pending=[pscustomobject]@{web='unknown';dns='unknown';traceOk=$false}
    Save-ClaudeProbeFindings $before.Report $pending
    $recheck=& (Join-Path $PSScriptRoot 'Open-ClaudeSafe.ps1') -CheckOnly -DesktopEntry -RequireFirewall
    if($recheck.Status -ne 'pass' -or $recheck.Port -ne $before.Port){throw '启动条件已改变。请重新检查。'}
    $argsTrace='-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "'+$trace+'" -RunDir "'+$work+'" -Seconds 100'
    $monitor=Start-Process -FilePath (Get-ClaudeWindowsPowerShell) -Verb RunAs -WorkingDirectory ([Environment]::SystemDirectory) -ArgumentList $argsTrace -WindowStyle Hidden -PassThru
    if(-not $monitor.WaitForExit(165000)){throw '监测未按时结束，请恢复 DigiLink 并查看系统跟踪状态。本次无法确认。'}
    if($monitor.ExitCode -eq 2){throw '请恢复 DigiLink。跟踪未能停止或原始文件未清理，请检查 ProgramData 下的 ClaudeSafeDns 目录和同名跟踪会话。'}
    if($monitor.ExitCode -ne 0){throw '采样器未正常启动或运行，无法确认。请保持 DigiLink 连接。'}
    $audit=Read-RunResult 'trace-result.json'
    if($audit.status -eq 'starting-failed'){
        $pending | Add-Member -NotePropertyName issue -NotePropertyValue (Get-ClaudeProbeIssue $null $audit)
        Save-ClaudeProbeFindings $before.Report $pending
        Write-GuideNotice (Get-ClaudeProbeIssueText $pending.issue) -Problem
        if(-not $FromDashboard){$pending}
        return
    }
    $sample=Read-RunResult 'probe.json'
    $assessment=Get-ClaudeProbeAssessment $sample $audit
    $phase='重连后的复核未通过。'
    $after=Get-DisconnectContext
    if($after.Report.probeBinding -ne $before.Report.probeBinding -or $after.Firefox -ne $before.Firefox){
        throw '实测前后网络、代理设置、程序或保护规则有变化。请等原线路恢复稳定后重试，本次未记为通过。'
    }
    Save-ClaudeProbeFindings $after.Report $assessment
    $labels=@{pass='本次通过';risk='风险';review='需核对';unknown='证据不足'}
    $problem=$assessment.web -ne 'pass' -or $assessment.dns -ne 'pass'
    $notice="临时 Firefox 网页断线测试 $($labels[$assessment.web])。Windows DNS 采样 $($labels[$assessment.dns])。"
    $reason=Get-ClaudeProbeIssueText $assessment.issue
    if($reason){$notice+=$reason}else{$notice+='请确认 DigiLink 已恢复。结果仅对应本次测试环境。'}
    Write-GuideNotice $notice -Problem:$problem
    if(-not $FromDashboard){$assessment}
}catch{
    if(-not $FromDashboard){throw}
    if(-not $phase){$phase='实测准备未完成。'}
    Write-GuideNotice ($phase+$_.Exception.Message) -Problem
}finally{
    if($work -and [IO.Directory]::Exists($work) -and [IO.Path]::GetDirectoryName($work) -eq $parent -and
       [IO.Path]::GetFileName($work) -cmatch '^ClaudeSafeProbe-[a-f0-9]{32}$' -and
       -not ([IO.File]::GetAttributes($work) -band [IO.FileAttributes]::ReparsePoint) -and (-not $monitor -or $monitor.HasExited)){
        if($ui -and -not $ui.HasExited -and -not [IO.File]::Exists((Join-Path $work 'trace.ready'))){
            try{'{}' | Out-File -LiteralPath (Join-Path $work 'trace-result.json') -Encoding ascii -NoClobber}catch{}
        }
        if($ui){$null=$ui.WaitForExit(15000)}
        foreach($name in 'settings.json','scope.json','probe.json','trace.done','trace.ready','user.ready','trace-result.json'){
            $path=Join-Path $work $name
            if([IO.File]::Exists($path)){Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue}
        }
        try{[IO.Directory]::Delete($work,$false)}catch{Write-Warning '临时测试目录仍有文件，请检查当前用户临时目录下的 ClaudeSafeProbe 文件夹。'}
    }
    if($held){$guardLock.ReleaseMutex()}
    if($guardLock){$guardLock.Dispose()}
    if($exclusive){$watchLock.ReleaseMutex()}
    if($watchLock){$watchLock.Dispose()}
    if($monitor){$monitor.Dispose()}
    if($ui){$ui.Dispose()}
}
