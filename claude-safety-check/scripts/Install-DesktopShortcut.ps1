[CmdletBinding(SupportsShouldProcess)]
param([string]$Name='Claude 安心检查',[string]$ConfigPath)

$ErrorActionPreference='Stop'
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
    $shell=New-Object -ComObject WScript.Shell
    $link=$shell.CreateShortcut($shortcut)
    $link.TargetPath=Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
    $link.Arguments=$arguments
    $link.WorkingDirectory=(Split-Path $dashboard)
    $link.Description='打开 Claude 使用环境安全检查面板'
    $link.Save()
    Write-Output $shortcut
}
