[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$FirefoxPath = 'C:\Program Files\Mozilla Firefox\firefox.exe',
    [string]$ProfilePath = (Join-Path $env:APPDATA 'Mozilla\Firefox\Profiles\ClaudeSafe'),
    [ValidateRange(1,65535)][int]$ProxyPort = 7892,
    [switch]$ShortcutOnly,
    [switch]$RequireFirewall,
    [string]$DigiLinkPath,
    [switch]$ReplaceShortcut
)

$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'FirefoxGuard.ps1')
. (Join-Path $PSScriptRoot 'ProxyOnly.Common.ps1')
$launcher=Join-Path $PSScriptRoot 'Open-ClaudeSafe.ps1'
$ps=Get-ClaudeWindowsPowerShell
if (-not [IO.File]::Exists($launcher) -or -not [IO.File]::Exists($ps)){throw '启动脚本或 Windows PowerShell 不存在。'}
$shortcutPath=Get-ClaudeDesktopEntry
$exists=Test-Path -LiteralPath $shortcutPath -ErrorAction Stop
$old=$null
if ($exists) {
    $old=Get-ClaudeFirefoxShortcutStatus -ShortcutPath $shortcutPath
    if ($old.Valid) {
        if (-not $PSBoundParameters.ContainsKey('ProfilePath')) {$ProfilePath=$old.ProfilePath}
        if (-not $PSBoundParameters.ContainsKey('FirefoxPath')) {$FirefoxPath=$old.FirefoxPath}
        if (-not $PSBoundParameters.ContainsKey('DigiLinkPath')) {$DigiLinkPath=$old.DigiLinkPath}
        if ($old.RequireFirewall) {$RequireFirewall=$true}
    }
}
$FirefoxPath=Resolve-ClaudeLocalPath $FirefoxPath
$ProfilePath=Resolve-ClaudeLocalPath $ProfilePath
if ($DigiLinkPath) {
    $DigiLinkPath=Resolve-ClaudeLocalPath $DigiLinkPath
    if ([IO.Path]::GetFileName($DigiLinkPath) -ne 'DigilinkCore.exe' -or -not [IO.File]::Exists($DigiLinkPath)) {throw '请提供已确认的 DigilinkCore.exe 本地完整路径。'}
}
if (-not (Test-ClaudeFirefoxBinary $FirefoxPath)) {throw '未找到 Firefox，或本机无法核实 Mozilla 签名。请确认官方安装路径。'}
if (-not (Test-ClaudeFirefoxProfilePath $ProfilePath -AllowNew:(-not $ShortcutOnly))) {
    throw '所选目录缺少 ClaudeSafe 配置、属于其他火狐配置或包含重定向。请选择未使用的本地空目录，保留现有配置。'
}
if ($exists) {
    $oldFields=Get-ClaudeShortcutFields $shortcutPath
    $legacy='--no-remote --profile "'+$ProfilePath+'" https://claude.ai/'
    $same=($old.Valid -and $old.ProfilePath -eq $ProfilePath -and $old.FirefoxPath -eq $FirefoxPath)
    $migrating=($oldFields.TargetPath -eq $FirefoxPath -and $oldFields.Arguments -eq $legacy)
    if (-not ($same -or $migrating -or $ReplaceShortcut)) {throw '已有同名入口，目标或参数不同。请核对后明确指定 -ReplaceShortcut 替换。'}
}
$destination=Join-Path $ProfilePath 'user.js'
$template=Join-Path (Split-Path -Parent $PSScriptRoot) 'assets\firefox\user.js'
if (-not $RequireFirewall) {
    # Pin the requirement when a prior group exists, even if currently disabled.
    $group=Get-ProxyOnlyCoverage -AppId 'Firefox'
    if ($group.Status -notin 'pass','review','absent') {throw '无法读取 Firefox 防火墙状态。如需严格检查，请使用 -RequireFirewall。'}
    if ($group.Status -ne 'absent') {$RequireFirewall=$true}
}
$line=New-ClaudeFirefoxArguments -LauncherPath $launcher -FirefoxPath $FirefoxPath -ProfilePath $ProfilePath -DigiLinkPath $DigiLinkPath -RequireFirewall:$RequireFirewall
$backup=$null; $shortcutBackup=$null
if (-not $ShortcutOnly) {
    if ((Get-ClaudeFirefoxSession $ProfilePath) -notin 'idle','other') {throw '专用配置正在使用或锁状态无法确认。请保存工作并关闭专用窗口后重试。'}
    if (-not $PSBoundParameters.ContainsKey('ProxyPort') -and [IO.File]::Exists($destination)) {
        $prev=Get-ClaudeFirefoxGuard $ProfilePath
        if (-not $prev.Readable -or $prev.Port -lt 1 -or $prev.ProxyIssues.Count) {throw '无法确认原代理端口，请核对后指定 -ProxyPort。'}
        $ProxyPort=$prev.Port
    }
    $content=[IO.File]::ReadAllText($template).Replace('__PROXY_PORT__',[string]$ProxyPort)
    if ($PSCmdlet.ShouldProcess($destination,"Install Firefox preferences and bind HTTP/HTTPS to local DigiLink port $ProxyPort")) {
        if (-not (Test-Path -LiteralPath $ProfilePath)) { $null=[IO.Directory]::CreateDirectory($ProfilePath) }
        if (-not (Test-ClaudeFirefoxProfilePath $ProfilePath -AllowNew) -or
            (Get-ClaudeFirefoxSession $ProfilePath) -notin 'idle','other') {throw '配置目录状态已改变。未写入文件。'}
        $tempFile=Join-Path $ProfilePath ('claudesafe-'+[guid]::NewGuid().ToString('N')+'.tmp')
        try {
            $bytes=[Text.UTF8Encoding]::new($false).GetBytes($content)
            $stream=[IO.File]::Open($tempFile,'CreateNew','Write','None')
            try {$stream.Write($bytes,0,$bytes.Length)} finally {$stream.Dispose()}
            if ([IO.File]::Exists($destination)) {
                $backup="$destination.before-install-$([guid]::NewGuid().ToString('N')).bak"
                [IO.File]::Replace($tempFile,$destination,$backup)
            } else {[IO.File]::Move($tempFile,$destination)}
        } finally {
            if ([IO.File]::Exists($tempFile)) {[IO.File]::Delete($tempFile)}
        }
    }
}
if ($PSCmdlet.ShouldProcess($shortcutPath,"Use the verified Firefox launcher. Require Firefox firewall group = $([bool]$RequireFirewall)")) {
    if (-not (Test-ClaudeFirefoxProfilePath $ProfilePath)) {throw '没有可核验的专用配置。未修改快捷方式。'}
    $staging=Join-Path ([IO.Path]::GetDirectoryName($shortcutPath)) ('ClaudeSafe-'+[guid]::NewGuid().ToString('N')+'.lnk')
    try {
        $shell=New-Object -ComObject WScript.Shell
        $shortcut=$shell.CreateShortcut($staging)
        $shortcut.TargetPath=$ps
        $shortcut.Arguments=$line
        $shortcut.WorkingDirectory=Split-Path $launcher
        $shortcut.IconLocation="$FirefoxPath,0"
        $shortcut.Description='打开 ClaudeSafe 前检查火狐、DigiLink 及防火墙'
        $shortcut.Save()
        $verified=Get-ClaudeFirefoxShortcutStatus -ShortcutPath $staging -FirefoxPath $FirefoxPath -ProfilePath $ProfilePath
        if (-not $verified.Valid -or $verified.RequireFirewall -ne [bool]$RequireFirewall -or
            [string]$verified.DigiLinkPath -ne [string]$DigiLinkPath) {throw '新入口校验失败。旧快捷方式未改变。'}
        if ($exists) {
            $current=Get-ClaudeShortcutFields $shortcutPath
            if ($current.Arguments -cne $oldFields.Arguments -or $current.TargetPath -ne $oldFields.TargetPath) {throw '旧入口已发生改变。请重新核对。'}
            $backupRoot=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'ClaudeSafety\ShortcutBackups'
            $null=[IO.Directory]::CreateDirectory($backupRoot)
            $shortcutBackup=Join-Path $backupRoot ('ClaudeSafe-'+[guid]::NewGuid().ToString('N')+'.lnk.bak')
            [IO.File]::Copy($shortcutPath,$shortcutBackup,$false)
            if ((Get-FileHash -LiteralPath $shortcutPath).Hash -ne (Get-FileHash -LiteralPath $shortcutBackup).Hash) {
                throw '旧入口备份校验失败。未替换入口。'
            }
            # Both link files reside on the same desktop volume, including redirected desktops.
            [IO.File]::Replace($staging,$shortcutPath,[NullString]::Value)
        } else {[IO.File]::Move($staging,$shortcutPath)}
    } finally {
        if ([IO.File]::Exists($staging)) {[IO.File]::Delete($staging)}
    }
}
[pscustomobject]@{
    ProfilePath=$ProfilePath; Preferences=$destination; ProxyPort=if(-not $ShortcutOnly){$ProxyPort};
    Shortcut=$shortcutPath; Backup=$backup; ShortcutBackup=$shortcutBackup; RequireFirewall=[bool]$RequireFirewall
}
