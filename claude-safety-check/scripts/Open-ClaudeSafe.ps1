[CmdletBinding()]
param(
    [string]$FirefoxPath = 'C:\Program Files\Mozilla Firefox\firefox.exe',
    [string]$ProfilePath = (Join-Path $env:APPDATA 'Mozilla\Firefox\Profiles\ClaudeSafe'),
    [string]$DigiLinkPath,
    [switch]$RequireFirewall,
    [switch]$LocalCheck,
    [switch]$CheckOnly,
    [switch]$DesktopEntry
)

$ErrorActionPreference='Stop'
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
    if ($CheckOnly) {return $report}
    if ($report.Status -ne 'pass' -and -not ($LocalCheck -and $report.Status -eq 'local')) {throw $report.Reason}
    if ($report.Session -eq 'locked' -or (Get-ClaudeFirefoxSession $ProfilePath) -notin 'idle','other') {
        throw 'ClaudeSafe 已在使用中或无法独占该配置。请切换至已打开的专用窗口，先保存工作再重启。'
    }
    $page=$report.StartPage
    if ($LocalCheck) {
        $file=Join-Path (Split-Path $PSScriptRoot -Parent) 'assets\firefox\check.html'
        $page=([uri](Resolve-Path -LiteralPath $file).ProviderPath).AbsoluteUri
    } elseif ($page -cne 'https://ip.net.coffee/claude/') {
        throw '无法确认 IP 检测页地址，启动已取消。'
    }
    $arguments='--no-remote --profile "'+$ProfilePath+'" "'+$page+'"'
    Start-Process -FilePath $FirefoxPath -ArgumentList $arguments -WorkingDirectory ([IO.Path]::GetDirectoryName($FirefoxPath)) -WindowStyle Normal
} catch {
    if ($CheckOnly) {return [pscustomobject]@{Status='unknown';Reason=$_.Exception.Message;Session='unknown';Firewall='unknown';Proxy='unknown';Port=0}}
    if (-not $DesktopEntry) {throw}
    Add-Type -AssemblyName PresentationFramework
    [void][Windows.MessageBox]::Show($_.Exception.Message+[Environment]::NewLine+'未打开新网页。请打开安心灯核对当前检查结果。','ClaudeSafe · 启动检查','OK','Warning')
    exit 1
}
