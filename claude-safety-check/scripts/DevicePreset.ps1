# The UI saves a baseline only after an explicit user action.
function Get-ClaudeWindowsLanguages {
    # PowerShell's resource language depends on its host. Query the user
    # directly so both collectors bind their reports to the same environment.
    if(-not ('ClaudeSafety.UserLanguages' -as [type])){
        Add-Type -ErrorAction Stop -TypeDefinition @'
using System.Runtime.InteropServices;
using System.Text;
namespace ClaudeSafety {
    public static class UserLanguages {
        [DllImport("kernel32.dll", ExactSpelling=true)]
        public static extern ushort GetUserDefaultUILanguage();
        [DllImport("kernel32.dll", ExactSpelling=true, CharSet=CharSet.Unicode)]
        public static extern int GetUserDefaultLocaleName(StringBuilder buffer, int count);
    }
}
'@
    }
    $id=[int][ClaudeSafety.UserLanguages]::GetUserDefaultUILanguage()
    $buffer=[Text.StringBuilder]::new(85)
    if($id -in 0,0x1000,0x1400 -or [ClaudeSafety.UserLanguages]::GetUserDefaultLocaleName($buffer,85) -le 1){throw 'No Windows language'}
    $ui=[Globalization.CultureInfo]::GetCultureInfo($id).Name
    $format=$buffer.ToString()
    foreach($name in $ui,$format){
        if($name -notmatch '^[a-z]{2,3}(-[a-z0-9]{2,8})*$'){throw 'Unsupported language'}
    }
    return [pscustomobject]@{Display=$ui;Format=$format}
}

function Get-ClaudeDeviceSettings {
    $ui=''; $format=''; $names=@()
    try{
        $languages=Get-ClaudeWindowsLanguages
        $ui=$languages.Display; $format=$languages.Format
        $names=@($ui,$format | Sort-Object -Unique)
    }catch{}
    [pscustomobject]@{TimeZoneId=[TimeZoneInfo]::Local.Id;Languages=$names;Display=$ui;Format=$format}
}

function Get-ClaudePresetFile {
    $base=[Environment]::GetFolderPath('LocalApplicationData')
    $file=Join-Path $base 'ClaudeSafety\Light\device-preset.json'
    foreach($path in (Join-Path $base 'ClaudeSafety'),(Join-Path $base 'ClaudeSafety\Light'),$file){
        if((Test-Path -LiteralPath $path -ErrorAction Stop) -and
            ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint)){throw 'Invalid preset path'}
    }
    return $file
}

function Assert-ClaudeDeviceSettings($Settings){
    if($Settings.TimeZoneId -isnot [string] -or $Settings.TimeZoneId -notin [TimeZoneInfo]::GetSystemTimeZones().Id -or
        $Settings.Languages -isnot [array] -or $Settings.Languages.Count -notin 1,2){throw 'Invalid local settings'}
    foreach($value in $Settings.Languages){
        if($value -isnot [string] -or $value -notmatch '\A[a-z]{2,3}(-[a-z0-9]{2,8})*\z'){throw 'Invalid local language'}
    }
}
function Read-ClaudeDevicePreset {
    $file=Get-ClaudePresetFile
    if(-not [IO.File]::Exists($file)){return $null}
    if([IO.FileInfo]::new($file).Length -gt 2048){throw 'Preset too large'}
    $raw=[IO.File]::ReadAllText($file)
    if(-not $raw.TrimStart().StartsWith('{')){throw 'Invalid preset'}
    $settings=ConvertFrom-Json -InputObject $raw -ErrorAction Stop
    if($settings.version -ne 1){throw 'Invalid preset'}
    Assert-ClaudeDeviceSettings $settings
    return $settings
}
function Save-ClaudeDevicePreset($Settings){
    Assert-ClaudeDeviceSettings $Settings
    Write-ClaudePrivateState (Get-ClaudePresetFile) ([ordered]@{version=1;TimeZoneId=$Settings.TimeZoneId;Languages=@($Settings.Languages)})
}
function Remove-ClaudeDevicePreset {
    if($null -ne (Read-ClaudeDevicePreset)){[IO.File]::Delete((Get-ClaudePresetFile))}
}
