#Requires -Version 5.1
# Protocol handlers and saved defaults are hints, not a live external-link test.
# Never log raw registry data, profile names, paths, arguments or visited URLs.
function New-ClaudeLinkItem([string]$Status,[string]$Summary,[string[]]$Evidence=@()) {
    [pscustomobject]@{Status=$Status;Summary=$Summary;Evidence=@($Evidence)}
}

function Initialize-ClaudeLinkNative {
    if ('ClaudeSafety.LinkShell' -as [type]) {return}
    Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
namespace ClaudeSafety {
    public static class LinkShell {
        [DllImport("shlwapi.dll",CharSet=CharSet.Unicode,ExactSpelling=true),DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int AssocQueryStringW(uint flags,int kind,string name,string verb,[Out] StringBuilder result,ref uint count);
        [DllImport("shell32.dll",CharSet=CharSet.Unicode,ExactSpelling=true),DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern IntPtr CommandLineToArgvW(string text,out int count);
        [DllImport("kernel32.dll"),DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern IntPtr LocalFree(IntPtr p);
        public static string Query(string protocol,int kind) {
            uint size=4096;
            var value=new StringBuilder((int)size);
            // ASSOCF_IS_PROTOCOL. No ShellExecute, user prompt or target launch.
            return AssocQueryStringW(0x1000,kind,protocol,null,value,ref size)==0 ? value.ToString() : "";
        }
        public static string[] Arguments(string command) {
            int count;
            IntPtr p=CommandLineToArgvW(command,out count);
            if (p==IntPtr.Zero) throw new InvalidOperationException();
            try {
                string[] args=new string[count];
                for(int i=0;i<count;i++) args[i]=Marshal.PtrToStringUni(Marshal.ReadIntPtr(p,i*IntPtr.Size));
                return args;
            } finally { LocalFree(p); }
        }
    }
}
'@
}

function Get-ClaudeLinkAssociation([ValidateSet('http','https')][string]$Scheme) {
    # Prefer the current shell's effective result. UserChoice and
    # UserChoiceLatest can retain stale or superseded values.
    $id=''; $exe=''; $stored=@()
    try {
        Initialize-ClaudeLinkNative
        $id=[ClaudeSafety.LinkShell]::Query($Scheme,20)
        $exe=[ClaudeSafety.LinkShell]::Query($Scheme,2)
    } catch {}
    $root="Software\Microsoft\Windows\Shell\Associations\UrlAssociations\$Scheme"
    foreach ($suffix in 'UserChoiceLatest\ProgId','UserChoiceLatest','UserChoice') {
        $key=$null
        try {
            $key=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey("$root\$suffix",$false)
            if (-not $key) {continue}
            $name=$key.GetValue('ProgId',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($name -is [string] -and $name -match '\A[A-Za-z0-9._-]{1,160}\z') {$stored+=$name}
        } catch {} finally {if ($key) {$key.Dispose()}}
    }
    if ($id -eq 'Undecided' -or $exe -match '\\OpenWith\.exe$') {$exe='';$id=''}
    $effective=[bool]($exe -match '^[A-Za-z]:\\[^:"*?<>|\x00-\x1f]+\.exe$' -and $id -match '\A[A-Za-z0-9._-]{1,160}\z')
    if (-not $effective) {
        $exe=''
        if ($stored.Count -and @($stored | Sort-Object -Unique).Count -eq 1) {$id=$stored[0]} else {$id=''}
    }
    [pscustomobject]@{ProgId=$id;Executable=$exe;Effective=$effective}
}

function Get-ClaudeLinkDefaults([string]$Directory) {
    $installs=@{}; $legacy=@(); $ask=$false
    foreach ($name in 'installs.ini','profiles.ini') {
        $file=Join-Path $Directory $name
        if (-not (Test-Path -LiteralPath $file -PathType Leaf -ErrorAction Stop)) {continue}
        $info=Get-Item -LiteralPath $file -Force -ErrorAction Stop
        if ($info.Length -gt 1MB -or ($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $info.LinkType -eq 'HardLink') {throw 'Unsupported preferences'}
        $sections=@{}; $section=''
        foreach ($line in [IO.File]::ReadAllLines($file)) {
            if ($line -match '^\s*($|[;#])') {continue}
            if ($line -match '^\s*\[([^\]]+)\]\s*$') {
                $section=$Matches[1]
                if ($sections.ContainsKey($section)) {throw 'Duplicate section'}
                $sections[$section]=@{}
            } elseif ($line -match '^\s*(Default|Path|IsRelative|StartWithLastProfile)\s*=\s*(.*?)\s*$') {
                $key=$Matches[1];$value=$Matches[2]
                if (-not $section -or $sections[$section].ContainsKey($key)) {throw 'Ambiguous defaults'}
                $sections[$section][$key]=$value
            } elseif ($line -match '^\s*\[') {throw 'Invalid section'}
        }
        foreach ($section in $sections.Keys) {
            $row=$sections[$section]
            if ($section -eq 'General') {$ask=$row.StartWithLastProfile -eq '0';continue}
            $install=''
            if ($name -eq 'installs.ini' -and $section -match '^[A-F0-9]{1,32}$') {$install=$section}
            elseif ($section -match '^Install([A-F0-9]{1,32})$') {$install=$Matches[1]}
            if ($install) {
                $value=$row.Default
            } elseif ($section -match '^Profile\d+$' -and $row.Default -eq '1') {
                $value=$row.Path
            } else {continue}
            if (-not $value) {throw 'Missing default'}
            $value=$value.Replace('/','\')
            if ($value -notmatch '^[a-z]:\\') {
                if ($value -match '^(\\|[a-z]:)' -or $row.IsRelative -eq '0') {throw 'Invalid default'}
                $value=Join-Path $Directory $value
            }
            if ($value -notmatch '^[a-z]:\\[^:"*?<>|\x00-\x1f]+$') {throw 'Invalid default'}
            $path=[IO.Path]::GetFullPath($value).TrimEnd('\')
            if ($install) {
                if ($installs.ContainsKey($install) -and $installs[$install] -ne $path) {throw 'Conflicting defaults'}
                $installs[$install]=$path
            } else {$legacy+=$path}
        }
    }
    [pscustomobject]@{Installs=$installs;Legacy=$legacy;Ask=$ask}
}

function Get-ClaudeLinkProcesses {
    $session=[Diagnostics.Process]::GetCurrentProcess().SessionId
    Get-CimInstance -ClassName Win32_Process -Filter "Name='firefox.exe' AND SessionId=$session" -Property ExecutablePath,CommandLine -ErrorAction Stop
}

function Get-ClaudeRunningLinkStatus($Entry) {
    $session=Get-ClaudeFirefoxSession $Entry.ProfilePath
    $rows=@(Get-ClaudeLinkProcesses)
    $active=0; $other=0; $unknown=0; $wrong=0
    foreach ($row in $rows) {
        if (-not $row.CommandLine) {$unknown++;continue}
        Initialize-ClaudeLinkNative
        $argv=[ClaudeSafety.LinkShell]::Arguments($row.CommandLine)
        if ($argv -contains '-contentproc' -or $argv -contains '--contentproc' -or $argv -contains '--backgroundtask') {continue}
        $profiles=@()
        for ($i=1;$i -lt $argv.Length;$i++) {
            if ($argv[$i] -match '^--?profile$') {
                $i++
                if ($i -ge $argv.Length) {throw 'Missing path'}
                $profiles+=$argv[$i]
            } elseif ($argv[$i] -match '^--?profile=(.+)$') {$profiles+=$Matches[1]}
        }
        if ($profiles.Count -gt 1) {$unknown++;continue}
        if ($profiles.Count -eq 0) {$other++;continue}
        if ($profiles[0] -notmatch '^[a-z]:\\') {$unknown++;continue}
        $profile=[IO.Path]::GetFullPath($profiles[0]).TrimEnd('\')
        if ($profile -ne $Entry.ProfilePath) {$other++;continue}
        if (-not $row.ExecutablePath) {$unknown++}
        elseif ($row.ExecutablePath -ne $Entry.FirefoxPath) {$wrong++}
        else {$active++}
    }
    $evidence=@("专用启动参数匹配 $active，其他主进程 $other，程序路径不符 $wrong，资料不全 $unknown")
    if ($wrong) {return New-ClaudeLinkItem 'review' '有其他 Firefox 程序指向专用配置，请核对启动入口。' $evidence}
    if ($unknown -or $session -eq 'unknown' -or $active -gt 1 -or (($session -eq 'locked') -ne ($active -eq 1))) {
        return New-ClaudeLinkItem 'unknown' '未能同时核实专用目录占用状态和启动参数。' $evidence
    }
    if ($active -eq 1) {return New-ClaudeLinkItem 'pass' '专用 Firefox 正在运行，程序、配置路径和占用状态匹配。' $evidence}
    if ($other) {return New-ClaudeLinkItem 'review' '仅发现其他 Firefox 进程。使用前请从专用入口打开。' $evidence}
    return New-ClaudeLinkItem 'info' '当前未发现运行中的专用 Firefox。' $evidence
}

function Get-ClaudeLinkLanguages([string]$Directory) {
    $seen=@{}; $fileCount=0
    foreach ($name in 'prefs.js','user.js') {
        $file=Join-Path $Directory $name
        if (-not (Test-Path -LiteralPath $file -PathType Leaf -ErrorAction Stop)) {continue}
        $info=Get-Item -LiteralPath $file -Force -ErrorAction Stop
        if ($info.Length -gt 8MB -or ($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $info.LinkType -eq 'HardLink') {throw 'Unsafe preferences'}
        $fileCount++
        foreach ($line in [IO.File]::ReadAllLines($file)) {
            if ($line -match '^\s*(//|#)' -or $line -cnotmatch 'intl\.accept_languages') {continue}
            if ($line -cnotmatch '^\s*user_pref\(\s*"intl\.accept_languages"\s*,\s*"([^"]*)"\s*\);\s*(?://.*)?$' -or $seen.ContainsKey($name)) {throw 'Ambiguous language'}
            $codes=@($Matches[1].Split(',') | ForEach-Object {$_.Trim()})
            if ($codes.Count -gt 12) {throw 'Too many languages'}
            $labels=foreach ($code in $codes) {
                if ($code -notmatch '\A[a-z]{2,3}(?:-[a-z]{4})?(?:-[a-z]{2}|-[0-9]{3})?\z') {throw 'Invalid language'}
                $code.ToLowerInvariant()
            }
            $seen[$name]=$labels -join ', '
        }
    }
    if (-not $fileCount) {throw 'No files'}
    if (-not $seen.Count) {return New-ClaudeLinkItem 'info' '未保存网页首选语言，实际语言需在专用窗口核对。'}
    if ($seen.Count -eq 2 -and $seen['prefs.js'] -ne $seen['user.js']) {throw 'Conflicting language'}
    return New-ClaudeLinkItem 'info' '已读取专用配置保存的网页首选语言。' @("语言顺序 $(@($seen.Values)[0])")
}

function Get-ClaudeLinkAudit {
    param($Entry,[switch]$ChatOnly)
    if (-not $ChatOnly -and -not (Test-Path Function:\Get-ClaudeContextHash)) {. (Join-Path $PSScriptRoot 'Collector.Common.ps1')}
    if (-not (Test-Path Function:\Get-ClaudeFirefoxSession)) {. (Join-Path $PSScriptRoot 'FirefoxGuard.ps1')}
    $result=[pscustomobject]@{
        Handler=New-ClaudeLinkItem 'unknown' '未能核实 Windows 打开网页链接时使用的程序。'
        DefaultProfile=New-ClaudeLinkItem 'unknown' '无法确认 Firefox 的默认配置。'
        Running=New-ClaudeLinkItem 'unknown' '未能核实 Firefox 进程与专用目录。'
        Languages=New-ClaudeLinkItem 'unknown' '未能核实专用配置的网页首选语言。'
        Binding=''
    }
    $valid=$Entry.Valid -is [bool] -and $Entry.Valid -and $Entry.FirefoxPath -match '^[a-z]:\\' -and $Entry.ProfilePath -match '^[a-z]:\\'
    if ($valid) {
        try {$result.Running=Get-ClaudeRunningLinkStatus $Entry} catch {}
        try {$result.Languages=Get-ClaudeLinkLanguages $Entry.ProfilePath} catch {}
    }
    if ($ChatOnly) {
        $result.Handler=New-ClaudeLinkItem 'na' '仅聊天模式已跳过默认浏览器检查。'
        $result.DefaultProfile=New-ClaudeLinkItem 'na' '仅聊天模式已跳过 Firefox 默认配置检查。'
        return $result
    }
    $parts=@('external-link-v1',$Entry.FirefoxPath,$Entry.ProfilePath)
    $complete=$valid
    $evidence=@();$different=$false;$installIds=@()
    foreach ($scheme in 'http','https') {
        $label='未核实'
        try {
            $assoc=Get-ClaudeLinkAssociation $scheme
            $id=$assoc.ProgId
            if ($assoc.Effective) {
                $parts+=@($scheme,$id,$assoc.Executable)
                if ($id -match '^FirefoxURL-([A-F0-9]{1,32})$') {$installIds+=$Matches[1]}
                if ($valid -and $assoc.Executable -eq $Entry.FirefoxPath) {$label='专用入口使用的 Firefox 程序'}
                elseif ($assoc.Executable -match '\\firefox\.exe$') {
                    if ($valid) {$label='其他 Firefox 程序';$different=$true} else {$label='Firefox'}
                } else {
                    $different=$true
                    $label=switch ([IO.Path]::GetFileName($assoc.Executable)) {
                        'chrome.exe' {'Chrome'}
                        'msedge.exe' {'Edge'}
                        default {'其他程序'}
                    }
                }
            } else {
                $complete=$false
                if ($id -match '^FirefoxURL(-|$)') {$label='登记为 Firefox，实际程序待核对'}
                elseif ($id) {$label='登记为其他程序，实际程序待核对';$different=$true}
            }
        } catch {$complete=$false}
        $evidence+="$($scheme.ToUpperInvariant())  $label"
    }
    if ($different) {$result.Handler=New-ClaudeLinkItem 'review' '外部网页链接可能在其他浏览器打开，请核对实际窗口。' $evidence}
    elseif ($complete) {$result.Handler=New-ClaudeLinkItem 'pass' '两类网页链接均关联同一 Firefox 程序，实际窗口仍需核对。' $evidence}
    else {$result.Handler.Evidence=$evidence}
    if (-not $valid) {return $result}
    try {
        $defaults=Get-ClaudeLinkDefaults (Join-Path $env:APPDATA 'Mozilla\Firefox')
        $targets=@()
        if ($defaults.Installs.Count) {
            $keys=@($installIds | Sort-Object -Unique)
            if (-not $keys.Count -or @($keys | Where-Object {-not $defaults.Installs.ContainsKey($_)}).Count) {
                $keys=@($defaults.Installs.Keys | Sort-Object)
            }
            foreach ($key in $keys) {$targets+=$defaults.Installs[$key];$parts+=@($key,$defaults.Installs[$key])}
        } else {$targets=@($defaults.Legacy);$parts+=$targets}
        if (-not $targets.Count) {throw 'Missing defaults'}
        $diff=@($targets | Where-Object {$_ -ne $Entry.ProfilePath}).Count
        $ev=@("已核对默认配置 $($targets.Count)，与专用配置不同 $diff")
        if ($diff) {
            $result.DefaultProfile=New-ClaudeLinkItem 'review' 'Firefox 默认配置可能打开普通窗口。可保留默认设置，手动核对链接落点。' $ev
        } elseif ($defaults.Ask) {
            $result.DefaultProfile=New-ClaudeLinkItem 'info' '启动时可能需要选择配置，请核对实际窗口。' $ev
        } else {
            $result.DefaultProfile=New-ClaudeLinkItem 'pass' '已登记的默认配置路径与专用目录相同，未实测外部链接。' $ev
        }
        $parts+=$defaults.Ask
    } catch {$complete=$false}
    if ($complete -and $result.Running.Status -ne 'unknown') {
        $parts+=@($result.Running.Status)+$result.Running.Evidence
        $result.Binding=Get-ClaudeContextHash $parts
    }
    return $result
}
