[CmdletBinding(SupportsShouldProcess)]
param([string]$Name='Claude 安心检查',[string]$ConfigPath)

$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'FirefoxGuard.ps1')
if([string]::IsNullOrWhiteSpace($Name) -or $Name.IndexOfAny([IO.Path]::GetInvalidFileNameChars()) -ge 0 -or $Name -match '[ .]$'){throw 'Expected a desktop shortcut name.'}
$dashboard=Join-Path $PSScriptRoot 'Show-ClaudeSafetyDashboard.ps1'
$arguments="-NoLogo -NoProfile -NonInteractive -STA -ExecutionPolicy RemoteSigned -WindowStyle Hidden -File `"$dashboard`""
if($ConfigPath){
    $file=Get-Item -LiteralPath $ConfigPath -Force
    if($file -isnot [IO.FileInfo] -or $file.FullName -match '["\x00-\x1f]'){throw 'Expected a configuration file.'}
    $arguments+=" -ConfigPath `"$($file.FullName)`""
}
$desktop=[Environment]::GetFolderPath('Desktop')
$shortcut=Join-Path $desktop "$Name.lnk"
if($PSCmdlet.ShouldProcess($shortcut,'Create desktop shortcut')){
    Write-ClaudeShortcutFields -ShortcutPath $shortcut -TargetPath (Get-ClaudeWindowsPowerShell) `
        -Arguments $arguments -WorkingDirectory (Split-Path $dashboard) `
        -Description '打开 Claude 使用环境安全检查面板'
    Write-Output $shortcut
}
