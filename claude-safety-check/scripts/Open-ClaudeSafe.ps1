[CmdletBinding()]
param(
    [string]$FirefoxPath = 'C:\Program Files\Mozilla Firefox\firefox.exe',
    [string]$ProfilePath = (Join-Path $env:APPDATA 'Mozilla\Firefox\Profiles\ClaudeSafe'),
    [string]$DigiLinkPath,
    [switch]$RequireFirewall,
    [switch]$LocalCheck,
    [switch]$CheckOnly,
    [switch]$WatchExisting,
    [switch]$DesktopEntry
)

$ErrorActionPreference='Stop'
$worker=$null
$lock=$null
$held=$false
$opened=$false
try {
    . (Join-Path $PSScriptRoot 'FirefoxGuard.ps1')
    . (Join-Path $PSScriptRoot 'ProxyOnly.Common.ps1')
    $existing=Get-ClaudeFirefoxShortcutStatus
    if ($existing.Valid) {
        if (-not $PSBoundParameters.ContainsKey('ProfilePath')) {$ProfilePath=$existing.ProfilePath}
        if (-not $PSBoundParameters.ContainsKey('FirefoxPath')) {$FirefoxPath=$existing.FirefoxPath}
        if (-not $PSBoundParameters.ContainsKey('DigiLinkPath')) {$DigiLinkPath=$existing.DigiLinkPath}
        if ($existing.RequireFirewall) {$RequireFirewall=$true}
    }
    $FirefoxPath=Resolve-ClaudeLocalPath $FirefoxPath
    $ProfilePath=Resolve-ClaudeLocalPath $ProfilePath
    if ($DesktopEntry -and (-not $existing.Valid -or $existing.ProfilePath -ne $ProfilePath -or
        $existing.FirefoxPath -ne $FirefoxPath -or [string]$existing.DigiLinkPath -ne [string]$DigiLinkPath)) {
        throw '专用入口与配置不一致。请用 Install-ClaudeFirefox.ps1 -ShortcutOnly 修复。'
    }
    $report=Get-ClaudeLaunchCheck -FirefoxPath $FirefoxPath -ProfilePath $ProfilePath -DigiLinkPath $DigiLinkPath -RequireFirewall:$RequireFirewall -LocalCheck:$LocalCheck
    if ($report.Status -ne 'pass' -and -not ($LocalCheck -and $report.Status -eq 'local')) {
        if($CheckOnly){return $report}
        throw $report.Reason
    }
    if($WatchExisting -and ($LocalCheck -or -not $DesktopEntry -or $report.Session -ne 'locked')){
        throw '没有可监控的已打开专用窗口。'
    }
    if (-not $WatchExisting -and ($report.Session -eq 'locked' -or (Get-ClaudeFirefoxSession $ProfilePath) -notin 'idle','other')) {
        $report.Status='review'
        $report.Reason='ClaudeSafe 已在使用中或无法独占该配置。请切换至已打开的专用窗口，先保存工作再重启。'
        if($CheckOnly){return $report}
        throw $report.Reason
    }
    $page=$report.StartPage
    if ($LocalCheck) {
        $file=Join-Path (Split-Path $PSScriptRoot -Parent) 'assets\firefox\check.html'
        $page=([uri](Resolve-Path -LiteralPath $file).ProviderPath).AbsoluteUri
    } elseif ($page -cne 'https://ip.net.coffee/claude/') {
        throw '无法确认 IP 检测页地址，启动已取消。'
    }
    $arguments='--no-remote --profile "'+$ProfilePath+'" "'+$page+'"'
    . (Join-Path $PSScriptRoot 'ClaudeSafeWatch.ps1')
    # Ordinary and local-only launches can also race a deliberate outage.
    # CheckOnly performs no launch and may itself be called inside the test.
    if(-not $CheckOnly){
        $lock=New-ClaudeSafeSessionLock
        try{$held=$lock.WaitOne(0)}catch [Threading.AbandonedMutexException]{$held=$true}
        if(-not $held){throw '专用窗口正在启动、受监控或进行断线实测。请稍后重试。'}
    }
    $mode=if($LocalCheck){'off'}else{Get-ClaudeWatchMode}
    if($mode -eq 'invalid'){throw '无法核实自动关窗设置，请在安心灯中重新设置。'}
    if($WatchExisting -and $mode -ne 'on'){throw '未授权自动关窗。'}
    if($mode -eq 'on'){
        if(-not $existing.Valid -or $FirefoxPath -ne $existing.FirefoxPath -or $ProfilePath -ne $existing.ProfilePath -or
           [string]$DigiLinkPath -ne [string]$existing.DigiLinkPath){throw '自动关窗只支持已核实的专用入口。'}
        . (Join-Path $PSScriptRoot 'ClaudeSafetyState.ps1')
        . (Join-Path $PSScriptRoot 'EnvironmentAudit.ps1')
        . (Join-Path $PSScriptRoot 'ClaudeSafeListener.ps1')
        . (Join-Path $PSScriptRoot 'ClaudeSafeTarget.ps1')
        . (Join-Path $PSScriptRoot 'ClaudeSafeHeartbeat.ps1')
        Initialize-ClaudeSafeWindows
        Initialize-ClaudeLinkNative
        $route=Get-ClaudeWatchRoute $existing $report
        if($WatchExisting){
            $target=Get-ClaudeSafeTarget -FirefoxPath $FirefoxPath -ProfilePath $ProfilePath
            if(-not $target){throw '无法唯一识别当前专用窗口。请保存工作，手动关闭专用 Firefox。'}
        }
        $report.Reason='自动关窗的本机条件已通过。本次预检未联网检查 Cloudflare，也未启动监控。'
    }
    if ($CheckOnly) {return $report}
    if($mode -eq 'on'){
        $worker=New-ClaudeWatchWorker $route
        if(-not (Test-ClaudeWatchBaseline $worker) -or (Test-ClaudeSafeListener @route) -ne 'ready' -or
           (Get-ClaudeWatchMode) -ne 'on'){throw '无法确认 DigiLink 能连接 Cloudflare，或监控设置已变化。请核对网络后重试。'}
    }
    if(-not $WatchExisting){
        if((Get-ClaudeFirefoxSession $ProfilePath) -notin 'idle','other'){throw '专用窗口已变化，请重新检查。'}
        if(-not $LocalCheck -and (Get-ClaudeWatchMode) -ne $mode){throw '自动关窗设置已变化，请重新打开专用入口。'}
        $before=[datetime]::UtcNow
        Start-Process -FilePath $FirefoxPath -ArgumentList $arguments -WorkingDirectory ([IO.Path]::GetDirectoryName($FirefoxPath)) -WindowStyle Normal
        $opened=$true
        # Firefox may hand off to a new browser process. Never guess its PID.
        # Keep the launch lock until a competing test can see profile ownership.
        $target=$null
        $clock=New-ClaudeWatchClock
        $lostDuringStart=$false
        do{
            Start-Sleep -Milliseconds 200
            if($mode -ne 'on'){
                if((Get-ClaudeFirefoxSession $ProfilePath) -eq 'locked'){return}
                continue
            }
            if((Test-ClaudeSafeListener @route) -ceq 'lost'){$lostDuringStart=$true}
            $target=Get-ClaudeSafeTarget -FirefoxPath $FirefoxPath -ProfilePath $ProfilePath -NotBeforeUtc $before
        }while(-not $target -and $clock.ElapsedMilliseconds -lt 15000)
        if($mode -ne 'on'){throw '未确认专用窗口已经启动。'}
        if(-not $target){throw '无法唯一核实启动的专用窗口。'}
        if($lostDuringStart){
            try{Write-ClaudeWatchStatus $target 'closing'}catch{}
            Invoke-ClaudeWatchClose $target 'local'
            return
        }
    }
    Start-ClaudeWatchLoop $target $route $worker
} catch {
    if ($CheckOnly) {return [pscustomobject]@{Status='unknown';Reason=$_.Exception.Message;Session='unknown';Firewall='unknown';Proxy='unknown';Port=0}}
    if($opened -or $WatchExisting){
        $warning='未能继续监控专用 Firefox。请先手动关闭专用窗口，并在安心灯中核对网络和关窗设置。'
        if($opened -and $mode -ne 'on'){$warning='暂时无法确认专用 Firefox 已启动。请先检查专用窗口，确认已退出后再做断线实测。'}
        if(-not $DesktopEntry){throw $warning}
        $popup=New-Object -ComObject WScript.Shell
        [void]$popup.Popup($warning,20,'ClaudeSafe · 断线自动关窗',(48 -bor 4096 -bor 65536))
        exit 1
    }
    if (-not $DesktopEntry) {throw}
    Add-Type -AssemblyName PresentationFramework
    [void][Windows.MessageBox]::Show($_.Exception.Message+[Environment]::NewLine+'未打开新网页。请打开安心灯核对当前检查结果。','ClaudeSafe · 启动检查','OK','Warning')
    exit 1
} finally {
    if($worker){try{$worker.Dispose()}catch{}}
    if($held){$lock.ReleaseMutex()}
    if($lock){$lock.Dispose()}
}
