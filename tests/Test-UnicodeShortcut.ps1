# Native Windows shell-link regression. No desktop writes, network or application launches.
$ErrorActionPreference='Stop'
$skill=Join-Path (Split-Path $PSScriptRoot -Parent) 'claude-safety-check'
. (Join-Path $skill 'scripts\FirefoxGuard.ps1')

function Assert-UnicodeShortcut([bool]$Ok,[string]$Label) {
    if (-not $Ok) {throw "Failed: $Label"}
    "PASS $Label"
}

$root=Join-Path ([IO.Path]::GetTempPath()) ('Link-'+[guid]::NewGuid().ToString('N'))
$dir=Join-Path $root '本机 快捷方式'
$target=Join-Path $dir '中文 目标.txt'
$lnk=Join-Path $dir 'Claude 安心使用.lnk'
$guarded=Join-Path $dir '安心灯 启动.lnk'
$broken=Join-Path $dir '损坏.lnk'
$legacy=Join-Path $root 'Legacy.lnk'
$psExe=Get-ClaudeWindowsPowerShell
$null=New-Item -ItemType Directory -Path $root -ErrorAction Stop
try {
    $null=New-Item -ItemType Directory -Path $dir -ErrorAction Stop
    [IO.File]::WriteAllText($target,'Local fixture only.')
    $line='--profile "用户 配置" --label "测试 & 启动"'
    $data=@{ShortcutPath=$lnk;TargetPath=$target;WorkingDirectory=$dir;Arguments=$line;Description='中文快捷方式'}
    $output=@(Write-ClaudeShortcutFields @data)
    Assert-UnicodeShortcut ($output.Count -eq 0 -and [IO.File]::Exists($lnk)) 'exact Chinese directory and filename, no pipeline output'
    $fields=Get-ClaudeShortcutFields -ShortcutPath $lnk
    Assert-UnicodeShortcut ($fields.TargetPath -eq $target) 'Chinese target path'
    Assert-UnicodeShortcut ($fields.WorkingDirectory -eq $dir) 'Chinese working directory'
    Assert-UnicodeShortcut ($fields.Arguments -ceq $line) 'Chinese values, spaces, ampersand and literal quotes'
    if ($fields.PSObject.Properties['Description']) {
        Assert-UnicodeShortcut ($fields.Description -ceq $data.Description) 'Chinese description'
    }

    # A complete guarded command line exceeds the legacy 260-character path buffer.
    $cmd=New-ClaudeFirefoxArguments -LauncherPath (Join-Path $dir 'Open-ClaudeSafe.ps1') -FirefoxPath (Join-Path $dir '火狐浏览器\firefox.exe') -ProfilePath (Join-Path $dir '专用配置\ClaudeSafe') -DigiLinkPath (Join-Path $dir '应用程序\DigilinkCore.exe') -RequireFirewall
    Write-ClaudeShortcutFields -ShortcutPath $guarded -TargetPath $psExe -Arguments $cmd -WorkingDirectory $dir -Description '测试受保护的启动入口' -IconLocation $psExe
    $read=Get-ClaudeShortcutFields $guarded
    Assert-UnicodeShortcut ($read.TargetPath -eq $psExe -and $read.WorkingDirectory -eq $dir) 'native launcher target with icon'
    Assert-UnicodeShortcut ($cmd.Length -gt 260 -and $read.Arguments -ceq $cmd) 'untruncated Unicode guard arguments and firewall switch'
    $before=(Get-FileHash -LiteralPath $lnk).Hash
    $refused=$false
    try {
        $data.Arguments='changed'
        Write-ClaudeShortcutFields @data
    } catch {$refused=$true}
    Assert-UnicodeShortcut ($refused -and $before -eq (Get-FileHash -LiteralPath $lnk).Hash) 'existing file never overwritten'

    $refused=$false
    try {$null=Get-ClaudeShortcutFields -ShortcutPath $broken} catch {$refused=$true}
    Assert-UnicodeShortcut ($refused -and -not [IO.File]::Exists($broken)) 'missing link never created by reader'
    [IO.File]::WriteAllText($broken,'not a shell link')
    $refused=$false
    try {$null=Get-ClaudeShortcutFields -ShortcutPath $broken} catch {$refused=$true}
    Assert-UnicodeShortcut ($refused -and [IO.File]::ReadAllText($broken) -ceq 'not a shell link') 'malformed link rejected without modifying bytes'
    Assert-UnicodeShortcut (-not (Get-ClaudeFirefoxShortcutStatus -ShortcutPath $broken).Valid) 'invalid shortcut never passes launcher checks'

    if ($legacy -notmatch '[^\x00-\x7f]' -and $psExe -notmatch '[^\x00-\x7f]') {
        $shell=New-Object -ComObject WScript.Shell
        $link=$null
        try {
            $link=$shell.CreateShortcut($legacy)
            $link.TargetPath=$psExe
            $link.WorkingDirectory=$root
            $link.Arguments='-NoProfile -NonInteractive'
            $link.Save()
        } finally {
            if ($null -ne $link) {[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($link)}
            [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($shell)
        }
        $read=Get-ClaudeShortcutFields -ShortcutPath $legacy
        Assert-UnicodeShortcut ($read.TargetPath -eq $psExe -and $read.WorkingDirectory -eq $root -and $read.Arguments -ceq '-NoProfile -NonInteractive') 'legacy WScript ASCII link remains readable'
        [IO.File]::Delete($broken)
        [IO.File]::Copy($legacy,$broken)
        $read=Get-ClaudeShortcutFields -ShortcutPath $broken
        Assert-UnicodeShortcut ($read.TargetPath -eq $psExe -and $read.Arguments -ceq '-NoProfile -NonInteractive') 'identical legacy bytes also read from a Chinese filename'
    }
} finally {
    foreach ($file in $target,$lnk,$guarded,$broken,$legacy) {
        if ([IO.File]::Exists($file)){[IO.File]::Delete($file)}
    }
    if ([IO.Directory]::Exists($dir)){[IO.Directory]::Delete($dir)}
    [IO.Directory]::Delete($root)
}
