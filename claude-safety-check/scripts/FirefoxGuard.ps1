# Read only the preferences that define the dedicated profile's network policy.
# Do not evaluate JS. Accept the literal format written by Firefox and user.js.
function Get-ClaudePreflightUrl { return 'https://ip.net.coffee/claude/' }

# Only upgrade the managed template. Comments, line endings and the local port
# are kept verbatim. A customized profile must be reviewed instead of reset.
function Get-ClaudeStartupUpdate([string]$Current,[string]$Template) {
    $old='user_pref("browser.startup.homepage", "https://claude.ai/");'
    $new=@(
        ('user_pref("browser.startup.homepage", "'+(Get-ClaudePreflightUrl)+'");')
        'user_pref("browser.sessionstore.resume_from_crash", false);'
        'user_pref("browser.sessionstore.resume_session_once", false);'
    )
    $lines=@($Current -split '\r?\n' | ForEach-Object {$_.Trim()} | Where-Object {$_ -and -not $_.StartsWith('//')})
    $expected=@($Template -split '\r?\n' | ForEach-Object {$_.Trim()} | Where-Object {$_ -and -not $_.StartsWith('//')})
    $target=$expected -join "`n"
    $block=$new -join "`n"
    if (-not $target.Contains($block)) {throw '专用启动模板缺少检测页或会话保护。'}
    if (($lines -join "`n") -ceq $target) {return $Current}
    if (($lines -join "`n") -cne $target.Replace($block,$old)) {
        throw '现有设置与受管旧版不一致，未改动。请先核对专用配置。'
    }
    $end=if ($Current.Contains("`r`n")) {"`r`n"} else {"`n"}
    return [regex]::Replace($Current,'(?m)^[ \t]*'+[regex]::Escape($old)+'[ \t]*(?=\r?$)',($new -join $end))
}

function Get-ClaudeFirefoxGuard([string]$ProfilePath) {
    $rules = [ordered]@{
        'network.proxy.type'             = '1'
        'network.proxy.http'             = '"127.0.0.1"'
        'network.proxy.ssl'              = '"127.0.0.1"'
        'network.proxy.http_port'        = $null
        'network.proxy.ssl_port'         = $null
        'network.proxy.share_proxy_settings' = 'true'
        'network.proxy.failover_direct'  = 'false'
        'network.proxy.allow_bypass'     = 'false'
        'network.proxy.no_proxies_on'    = $null
        'network.dns.disabled'           = 'true'
        'network.dns.disablePrefetch'    = 'true'
        'network.dns.disablePrefetchFromHTTPS' = 'true'
        'media.peerconnection.enabled'   = 'false'
        'geo.enabled'                    = 'false'
        'permissions.default.geo'        = '2'
        'permissions.default.camera'     = '2'
        'permissions.default.microphone' = '2'
        'permissions.default.desktop-notification' = '2'
        'browser.startup.page' = '1'
        'browser.startup.homepage' = '"'+(Get-ClaudePreflightUrl)+'"'
        'browser.sessionstore.resume_from_crash' = 'false'
        'browser.sessionstore.resume_session_once' = 'false'
    }
    $values = @{}
    $issues = @()
    $unreadable = $false
    foreach ($file in 'user.js','prefs.js') {
        $path = Join-Path $ProfilePath $file
        $prefs = @{}
        try {
            if (Test-Path -LiteralPath $path -PathType Leaf -ErrorAction Stop) {
                foreach ($line in [IO.File]::ReadLines($path)) {
                    if ($line -cmatch '^\s*(?://|#|$)') { continue }
                    # Do not guess at block comments, multiple statements on a line,
                    # escaped keys or malformed overrides. These files are not JS code.
                    if ($line -cnotmatch '^\s*user_pref\(\s*"([^"\\]+)"\s*,\s*("(?:[^"\\]|\\.)*"|true|false|-?\d+)\s*\);\s*(?://.*)?$') {
                        $unreadable=$true
                        continue
                    }
                    $key = $Matches[1]
                    $value = $Matches[2]
                    if ($key -cnotin $rules.Keys) { continue }
                    # The previous run's saved homepage is superseded by user.js on next start.
                    if ($file -eq 'prefs.js' -and $key -like 'browser.*') { continue }
                    if ($prefs.ContainsKey($key)) { $issues += "$key (duplicate)" }
                    $prefs[$key] = $value
                }
            }
        } catch { $unreadable = $true }
        foreach ($key in $rules.Keys) {
            # Firefox can omit defaults in prefs.js. A conflicting saved value
            # may indicate that an open session has not picked up user.js yet.
            if ($file -eq 'prefs.js') {
                if ($prefs.ContainsKey($key) -and $prefs[$key] -cne $values[$key]) {
                    $issues += "$key (prefs.js)"
                }
                continue
            }
            $value = $prefs[$key]
            $values[$key] = $value
            $valid = $value -ceq $rules[$key]
            if ($key -like '*_port') {
                $valid = $value -cmatch '^[1-9][0-9]{0,4}$' -and [int]$value -le 65535
            } elseif ($key -eq 'network.proxy.no_proxies_on') {
                $valid = $value -cmatch '^"[^"]*"$'
                if ($valid -and $value -ne '""') {
                    foreach ($hostName in $value.Trim('"').Split(',')) {
                        if ($hostName.Trim() -notin @('localhost','127.0.0.1','::1','[::1]')) { $valid = $false }
                    }
                }
            }
            if (-not $valid) { $issues += $key }
        }
    }
    if ($values['network.proxy.http_port'] -cne $values['network.proxy.ssl_port']) { $issues += 'network.proxy.ssl_port' }
    $proxyIssues = @($issues | Where-Object { $_ -like 'network.proxy.*' } | Select-Object -Unique)
    $dnsIssues = @($issues | Where-Object { $_ -like 'network.dns.*' } | Select-Object -Unique)
    $rtcIssues = @($issues | Where-Object { $_ -like 'media.*' } | Select-Object -Unique)
    [pscustomobject]@{
        Readable = (-not $unreadable -and (Test-Path -LiteralPath (Join-Path $ProfilePath 'user.js') -PathType Leaf -ErrorAction SilentlyContinue))
        Port = if ($values['network.proxy.http_port'] -cmatch '^[1-9][0-9]{0,4}$' -and [int]$values['network.proxy.http_port'] -le 65535) { [int]$values['network.proxy.http_port'] } else { 0 }
        ProxyIssues = $proxyIssues
        DnsIssues = $dnsIssues
        WebRtcIssues = $rtcIssues
        StartupIssues = @($issues | Where-Object {$_ -like 'browser.*'} | Select-Object -Unique)
        LocationIssues = @($issues | Where-Object {$_ -in @('geo.enabled','permissions.default.geo') -or $_ -match '^(geo\.enabled|permissions\.default\.geo) '} | Select-Object -Unique)
        DeviceIssues = @($issues | Where-Object {$_ -match '^permissions\.default\.(camera|microphone|desktop-notification)( |$)'} | Select-Object -Unique)
    }
}

function Get-ClaudeFirefoxSession([string]$ProfilePath) {
    # A stale parent.lock can remain after Firefox exits. Its existence alone
    # should never count as a live session. Do not read tabs or browsing data.
    $lock = Join-Path $ProfilePath 'parent.lock'
    try {
        if (Test-Path -LiteralPath $lock -PathType Leaf -ErrorAction Stop) {
            $handle = [IO.File]::Open($lock, 'Open', 'Read', 'ReadWrite, Delete')
            $handle.Dispose()
        }
        if (-not (Get-Process -Name firefox -ErrorAction SilentlyContinue)) { return 'idle' }
        return 'other'
    } catch [IO.IOException] {
        if (($_.Exception.HResult -band 0xffff) -eq 32) { return 'locked' }
        return 'unknown'
    } catch { return 'unknown' }
}

function Resolve-ClaudeLocalPath([string]$Path) {
    if ($Path -notmatch '^[A-Za-z]:\\[^:"%*?<>|\x00-\x1f]+$' -or $Path -match '\\(\.{1,2}|[^\\]*[ .])(?:\\|$)') {
        throw '需要本地绝对路径。'
    }
    $full=[IO.Path]::GetFullPath($Path).TrimEnd('\')
    if ($full.Length -lt 4 -or [IO.DriveInfo]::new($full.Substring(0,3)).DriveType -ne 'Fixed') {
        throw '只接受本地固定磁盘上的路径。'
    }
    return $full
}

function Test-ClaudeFirefoxProfilePath([string]$ProfilePath,[switch]$AllowNew) {
    try {
        if (-not $ProfilePath) {return $false}
        $full=Resolve-ClaudeLocalPath $ProfilePath
        $ancestor=$full
        while ($ancestor.Length -gt 3) {
            if (Test-Path -LiteralPath $ancestor -ErrorAction Stop) {
                $item=Get-Item -LiteralPath $ancestor -Force -ErrorAction Stop
                if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {return $false}
            }
            $ancestor=[IO.Path]::GetDirectoryName($ancestor)
        }
        # Old and new dedicated profiles are launched via --profile, never by
        # replacing a default or another entry in Firefox's profile manager.
        $mozilla=Join-Path $env:APPDATA 'Mozilla\Firefox'
        foreach ($ini in 'profiles.ini','installs.ini') {
            $file=Join-Path $mozilla $ini
            if (-not (Test-Path -LiteralPath $file -PathType Leaf -ErrorAction Stop)) {continue}
            foreach ($line in [IO.File]::ReadAllLines($file)) {
                if ($line -notmatch '^\s*(?:Path|Default)\s*=\s*(.+)$') {continue}
                $stored=$Matches[1].Trim().Replace('/','\')
                if ($stored -in '0','1') {continue}
                if (-not [IO.Path]::IsPathRooted($stored)) { $stored=[IO.Path]::Combine($mozilla,$stored) }
                if ($full -eq [IO.Path]::GetFullPath($stored).TrimEnd('\')) {return $false}
            }
        }
        if (-not (Test-Path -LiteralPath $full -PathType Container -ErrorAction Stop)) {return [bool]$AllowNew}
        foreach ($name in 'user.js','prefs.js','parent.lock') {
            $path=Join-Path $full $name
            if (Test-Path -LiteralPath $path -ErrorAction Stop) {
                $entry=Get-Item -LiteralPath $path -Force -ErrorAction Stop
                if ($entry.PSIsContainer -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $entry.LinkType -eq 'HardLink') {return $false}
            }
        }
        $js=Join-Path $full 'user.js'
        if (-not [IO.File]::Exists($js)) {
            return ($AllowNew -and -not (Get-ChildItem -LiteralPath $full -Force -ErrorAction Stop | Select-Object -First 1))
        }
        $first=Get-Content -LiteralPath $js -Encoding UTF8 -TotalCount 1 -ErrorAction Stop
        return $first -ceq '// Dedicated Claude Firefox profile. Keep this profile separate from daily browsing.'
    } catch {return $false}
}

function Test-ClaudeFirefoxBinary([string]$FirefoxPath) {
    try {
        $file=Resolve-ClaudeLocalPath $FirefoxPath
        if ([IO.Path]::GetFileName($file) -ne 'firefox.exe') {return $false}
        $info=[Diagnostics.FileVersionInfo]::GetVersionInfo($file)
        if ($info.OriginalFilename -ne 'firefox.exe' -or $info.CompanyName -ne 'Mozilla Corporation') {return $false}
        $cert=[Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile($file)
        if ($cert.Subject -notmatch '(?:^|,\s*)O=Mozilla Corporation(?:,|$)') {return $false}
        # WinVerifyTrust with WTD_CACHE_ONLY_URL_RETRIEVAL. Never contact a
        # certificate service from the offline dashboard.
        if (-not ('ClaudeSafety.OfflineFileTrust' -as [type])) {
            Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace ClaudeSafety {
    public static class OfflineFileTrust {
        [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
        struct FileInfo {
            public uint Size;
            [MarshalAs(UnmanagedType.LPWStr)] public string Path;
            public IntPtr File, KnownSubject;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct TrustData {
            public uint Size;
            public IntPtr Policy, Client;
            public uint UiChoice, Revocation, UnionChoice;
            public IntPtr File;
            public uint StateAction;
            public IntPtr State, Url;
            public uint Flags, UiContext;
            public IntPtr Settings;
        }
        [DllImport("wintrust.dll", ExactSpelling=true)]
        static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref TrustData data);
        public static bool IsTrusted(string path) {
            var action = new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
            var file = new FileInfo { Size=(uint)Marshal.SizeOf(typeof(FileInfo)), Path=path };
            var data = new TrustData { Size=(uint)Marshal.SizeOf(typeof(TrustData)),
                UiChoice=2, UnionChoice=1, Flags=0x1000 };
            data.File=Marshal.AllocHGlobal((int)file.Size);
            try {
                Marshal.StructureToPtr(file, data.File, false);
                try { return WinVerifyTrust(new IntPtr(-1), ref action, ref data)==0; }
                finally { Marshal.DestroyStructure(data.File, typeof(FileInfo)); }
            } finally { Marshal.FreeHGlobal(data.File); }
        }
    }
}
'@
        }
        return [ClaudeSafety.OfflineFileTrust]::IsTrusted($file)
    } catch {return $false}
}

function Get-ClaudeProxyListener {
    param([int]$Port, [object[]]$Listeners, [string]$DigiLinkPath)
    $row=[ordered]@{Status='unknown';Reason='无法确认本地代理身份。';Port=$Port;ProcessId=0;Owner='';Path=''}
    try {
        if ($Port -lt 1 -or $Port -gt 65535) {throw 'Port'}
        if (-not $PSBoundParameters.ContainsKey('Listeners')) {
            $Listeners=@(Get-NetTCPConnection -State Listen -ErrorAction Stop)
        }
        $found=@($Listeners | Where-Object {$_.LocalPort -eq $Port -and $_.LocalAddress -in @('127.0.0.1','0.0.0.0','::')})
        if ($found.Count -ne 1 -or $found[0].LocalAddress -ne '127.0.0.1') {
            $row.Status='review'
            $row.Reason=if ($found.Count) {'代理端口存在不明确或非回环的监听。'} else {"本机端口 $Port 未监听。请先连接 DigiLink。"}
            return [pscustomobject]$row
        }
        $row.ProcessId=[int]$found[0].OwningProcess
        if ($row.ProcessId -le 0) {throw 'Missing PID'}
        $owner=Get-Process -Id $row.ProcessId -ErrorAction Stop
        $row.Owner=[string]$owner.ProcessName
        if ($row.Owner -ne 'DigilinkCore') {
            $row.Status='review'; $row.Reason="端口 $Port 由其他程序占用。"
            return [pscustomobject]$row
        }
        $row.Path=Resolve-ClaudeLocalPath ([string]$owner.Path)
        $trusted=if ($DigiLinkPath) {Resolve-ClaudeLocalPath $DigiLinkPath} else {
            foreach ($parent in @(([Environment]::GetFolderPath('LocalApplicationData')+'\Programs'),
                                 [Environment]::GetFolderPath('ProgramFiles'),[Environment]::GetFolderPath('ProgramFilesX86'))) {
                if ($parent) {[IO.Path]::Combine($parent,'Digilink','DigilinkCore.exe')}
            }
        }
        if ($row.Path -notin $trusted -or [IO.Path]::GetFileName($row.Path) -ne 'DigilinkCore.exe') {
            $row.Status='review'; $row.Reason='DigiLink 监听程序的路径与预期不符。'
            return [pscustomobject]$row
        }
        $sibling=Join-Path ([IO.Path]::GetDirectoryName($row.Path)) 'Digilink.exe'
        $meta=[Diagnostics.FileVersionInfo]::GetVersionInfo($sibling)
        if (-not [IO.File]::Exists($row.Path) -or $meta.OriginalFilename -ne 'Digilink.exe' -or
            $meta.ProductName -ne 'Digilink' -or $meta.CompanyName -ne 'Digilink') {
            $row.Status='review'; $row.Reason='DigiLink 安装目录缺少匹配的程序。'
        } else {
            $row.Status='pass'; $row.Reason="端口 $Port 仅在本机回环上监听，进程名和 DigiLink 安装位置匹配。"
        }
    } catch {}
    return [pscustomobject]$row
}

function Get-ClaudeDesktopEntry {
    return [IO.Path]::Combine([Environment]::GetFolderPath('Desktop'),'Claude 安心使用.lnk')
}

function Get-ClaudeWindowsPowerShell {
    return [IO.Path]::Combine([Environment]::SystemDirectory,'WindowsPowerShell\v1.0\powershell.exe')
}

function New-ClaudeFirefoxArguments {
    param([string]$LauncherPath,[string]$FirefoxPath,[string]$ProfilePath,[string]$DigiLinkPath,[switch]$RequireFirewall)
    $paths=foreach ($path in $LauncherPath,$FirefoxPath,$ProfilePath) {Resolve-ClaudeLocalPath $path}
    $line='-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -WindowStyle Hidden -File "{0}" -FirefoxPath "{1}" -ProfilePath "{2}"' -f $paths
    if ($DigiLinkPath) {$line+=' -DigiLinkPath "'+(Resolve-ClaudeLocalPath $DigiLinkPath)+'"'}
    if ($RequireFirewall) {$line+=' -RequireFirewall'}
    return $line+' -DesktopEntry'
}

function Test-ClaudeLauncherPath([string]$Actual,[string]$Expected) {
    if (-not [IO.File]::Exists($Actual) -or -not [IO.File]::Exists($Expected)) {return $false}
    if ($Actual -eq $Expected) {return $true}
    $base=if ($env:CODEX_HOME) {$env:CODEX_HOME} else {Join-Path $env:USERPROFILE '.codex'}
    $installed=Join-Path $base 'skills\claude-safety-check\scripts\Open-ClaudeSafe.ps1'
    if ($Actual -ne $installed) {return $false}
    foreach ($file in 'Open-ClaudeSafe.ps1','FirefoxGuard.ps1','ProxyOnly.Common.ps1',
        'ClaudeSafeWatch.ps1','ClaudeSafeListener.ps1','ClaudeSafeTarget.ps1','ClaudeSafeHeartbeat.ps1',
        'PublicEgress.ps1','EnvironmentAudit.ps1','LinkAudit.ps1','ClaudeSafetyState.ps1') {
        $first=Join-Path ([IO.Path]::GetDirectoryName($Actual)) $file
        $second=Join-Path ([IO.Path]::GetDirectoryName($Expected)) $file
        if ((Get-FileHash -LiteralPath $first -ErrorAction Stop).Hash -ne (Get-FileHash -LiteralPath $second -ErrorAction Stop).Hash) {return $false}
    }
    return $true
}

function Initialize-ClaudeShellLink {
    if ('ClaudeSafety.UnicodeLink' -as [type]) {return}
    # WScript.Shell can silently turn Chinese filenames into question marks.
    # Use the wide interface, in vtable order. Never resolve, launch or save on read.
    Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Text;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
namespace ClaudeSafety {
    [ComImport, Guid("00021401-0000-0000-C000-000000000046")]
    internal class ShellLink {}
    [ComImport, Guid("000214F9-0000-0000-C000-000000000046"),
     InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    internal interface IShellLinkW {
        void GetPath([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder value, int size, IntPtr data, uint flags);
        void GetIDList(out IntPtr id);
        void SetIDList(IntPtr id);
        void GetDescription([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder value, int size);
        void SetDescription([MarshalAs(UnmanagedType.LPWStr)] string value);
        void GetWorkingDirectory([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder value, int size);
        void SetWorkingDirectory([MarshalAs(UnmanagedType.LPWStr)] string value);
        void GetArguments([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder value, int size);
        void SetArguments([MarshalAs(UnmanagedType.LPWStr)] string value);
        void GetHotkey(out short value);
        void SetHotkey(short value);
        void GetShowCmd(out int value);
        void SetShowCmd(int value);
        void GetIconLocation([Out, MarshalAs(UnmanagedType.LPWStr)] StringBuilder value, int size, out int index);
        void SetIconLocation([MarshalAs(UnmanagedType.LPWStr)] string value, int index);
        void SetRelativePath([MarshalAs(UnmanagedType.LPWStr)] string value, uint reserved);
        void Resolve(IntPtr window, uint flags);
        void SetPath([MarshalAs(UnmanagedType.LPWStr)] string value);
    }
    public static class UnicodeLink {
        public static string[] Read(string path) {
            object obj = new ShellLink();
            try {
                ((IPersistFile)obj).Load(path, 0);
                IShellLinkW link = (IShellLinkW)obj;
                const int size = 32768;
                StringBuilder target = new StringBuilder(size), args = new StringBuilder(size),
                              dir = new StringBuilder(size), description = new StringBuilder(size);
                link.GetPath(target, size, IntPtr.Zero, 0);
                link.GetArguments(args, size);
                link.GetWorkingDirectory(dir, size);
                link.GetDescription(description, size);
                if (target.Length == 0 || target.Length >= size-1 || args.Length >= size-1 || dir.Length >= size-1)
                    throw new InvalidOperationException("Empty target or truncated shell link.");
                return new string[] {target.ToString(), args.ToString(), dir.ToString(), description.ToString()};
            } finally { Marshal.FinalReleaseComObject(obj); }
        }
        public static void Save(string path, string target, string args, string dir, string description, string icon) {
            object obj = new ShellLink();
            try {
                IShellLinkW link = (IShellLinkW)obj;
                link.SetPath(target);
                link.SetWorkingDirectory(dir);
                link.SetArguments(args);
                link.SetDescription(description);
                if (!String.IsNullOrEmpty(icon)) link.SetIconLocation(icon, 0);
                ((IPersistFile)obj).Save(path, true);
            } finally { Marshal.FinalReleaseComObject(obj); }
        }
    }
}
'@
}

function Get-ClaudeShortcutFields([string]$ShortcutPath) {
    $entry=Get-Item -LiteralPath $ShortcutPath -Force -ErrorAction Stop
    if ($entry -isnot [IO.FileInfo] -or $entry.Extension -ne '.lnk' -or $entry.Length -lt 76 -or
        $entry.Length -gt 1MB -or ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint)) {throw '无效的快捷方式。'}
    Initialize-ClaudeShellLink
    $fields=[ClaudeSafety.UnicodeLink]::Read($entry.FullName)
    return [pscustomobject]@{TargetPath=$fields[0];Arguments=$fields[1];WorkingDirectory=$fields[2];Description=$fields[3]}
}

function Write-ClaudeShortcutFields {
    param([string]$ShortcutPath,[string]$TargetPath,[string]$Arguments,[string]$WorkingDirectory,[string]$Description,[string]$IconLocation)
    if ([IO.Path]::GetExtension($ShortcutPath) -ne '.lnk' -or -not [IO.Path]::IsPathRooted($ShortcutPath) -or
        (Test-Path -LiteralPath $ShortcutPath -ErrorAction Stop)) {throw '请指定新的快捷方式。'}
    Initialize-ClaudeShellLink
    $temp=Join-Path ([IO.Path]::GetDirectoryName($ShortcutPath)) ('ClaudeLink-'+[guid]::NewGuid().ToString('N')+'.lnk')
    try {
        [ClaudeSafety.UnicodeLink]::Save($temp,$TargetPath,$Arguments,$WorkingDirectory,$Description,$IconLocation)
        $check=Get-ClaudeShortcutFields $temp
        if ($check.TargetPath -ne $TargetPath -or $check.Arguments -cne $Arguments -or
            $check.WorkingDirectory -ne $WorkingDirectory) {throw '新快捷方式的目标、参数或工作目录校验失败。'}
        [IO.File]::Move($temp,$ShortcutPath)
    } finally {
        if ([IO.File]::Exists($temp)) {[IO.File]::Delete($temp)}
    }
}

function Get-ClaudeFirefoxShortcutStatus {
    param(
        [string]$ShortcutPath=(Get-ClaudeDesktopEntry), [string]$ProfilePath,
        [string]$FirefoxPath, [string]$LauncherPath=(Join-Path $PSScriptRoot 'Open-ClaudeSafe.ps1')
    )
    $row=[ordered]@{
        Valid=$false; Reason='未找到可核验的受保护快捷方式。'; ShortcutPath=$ShortcutPath
        FirefoxPath=''; ProfilePath=''; DigiLinkPath=''; RequireFirewall=$false
    }
    try {
        $row.Reason='无法读取桌面快捷方式，请检查文件完整性和读取权限。'
        try {$link=Get-ClaudeShortcutFields $ShortcutPath}
        catch [System.Management.Automation.ItemNotFoundException] {
            $row.Reason='桌面上未找到 Claude 安心使用 快捷方式。'
            return [pscustomobject]$row
        }
        $ps=Get-ClaudeWindowsPowerShell
        if ($link.TargetPath -ne $ps -or -not [IO.File]::Exists($ps)) {
            $row.Reason='桌面入口没有使用受保护的启动脚本。'
            return [pscustomobject]$row
        }
        $row.Reason='启动入口路径或参数异常。请重新创建专用快捷方式。'
        if ($link.Arguments -notmatch ' -File "([^"]+)" -FirefoxPath "([^"]+)" -ProfilePath "([^"]+)"(?: -DigiLinkPath "([^"]+)")?( -RequireFirewall)? -DesktopEntry$') {return [pscustomobject]$row}
        $parsed=$Matches
        $target=Resolve-ClaudeLocalPath $parsed[1]
        $binary=Resolve-ClaudeLocalPath $parsed[2]
        $profileDir=Resolve-ClaudeLocalPath $parsed[3]
        $core=if ($parsed[4]) {Resolve-ClaudeLocalPath $parsed[4]} else {''}
        $required=[bool]$parsed[5]
        $expected=New-ClaudeFirefoxArguments -LauncherPath $target -FirefoxPath $binary -ProfilePath $profileDir -DigiLinkPath $core -RequireFirewall:$required
        if ($expected -cne $link.Arguments -or -not (Test-ClaudeLauncherPath $target $LauncherPath) -or
            $link.WorkingDirectory -ne [IO.Path]::GetDirectoryName($target) -or
            ($ProfilePath -and (Resolve-ClaudeLocalPath $ProfilePath) -ne $profileDir) -or
            ($FirefoxPath -and (Resolve-ClaudeLocalPath $FirefoxPath) -ne $binary)) {return [pscustomobject]$row}
        if (-not (Test-ClaudeFirefoxBinary $binary)) {
            $row.Reason='无法确认入口的 Firefox 文件或 Mozilla 签名。'
            return [pscustomobject]$row
        }
        if (-not (Test-ClaudeFirefoxProfilePath $profileDir)) {
            $row.Reason='入口未指向可核验的独立 ClaudeSafe 配置。'
            return [pscustomobject]$row
        }
        $row.Valid=$true
        $row.FirefoxPath=$binary; $row.ProfilePath=$profileDir; $row.DigiLinkPath=$core
        $row.RequireFirewall=$required
        $row.Reason=if ($required) {'启动前检查专用配置、DigiLink 和 Firefox 防火墙规则。'} else {'启动前检查专用配置及 DigiLink。未要求始终保留 Firefox 防火墙规则。'}
    } catch {}
    return [pscustomobject]$row
}

function Get-ClaudeLaunchCheck {
    param([string]$FirefoxPath,[string]$ProfilePath,[string]$DigiLinkPath,[switch]$RequireFirewall,[switch]$LocalCheck)
    $row=[ordered]@{Status='unknown';Reason='启动检查未完成。请打开安心灯查看详情。';Session='unknown';Firewall='unknown';Proxy='unknown';Port=0}
    try {
        if (-not (Test-ClaudeFirefoxBinary $FirefoxPath)) {
            $row.Reason='Firefox 程序缺失，或无法在本机核实 Mozilla 签名。'
            return [pscustomobject]$row
        }
        if (-not (Test-ClaudeFirefoxProfilePath $ProfilePath)) {
            $row.Reason='未能确认独立 ClaudeSafe 配置。请先修复配置。'
            return [pscustomobject]$row
        }
        $row.Session=Get-ClaudeFirefoxSession $ProfilePath
        if ($row.Session -notin 'idle','other','locked') {
            $row.Reason='无法核对专用配置是否正在使用。请先检查现有窗口。'
            return [pscustomobject]$row
        }
        $guard=Get-ClaudeFirefoxGuard $ProfilePath
        if ($guard.StartupIssues.Count) {
            $row.Status='review'; $row.Reason='专用启动页或会话恢复设置有误。请用 Install-ClaudeFirefox.ps1 -StartupOnly 更新旧版启动设置。'
            return [pscustomobject]$row
        }
        if (-not $guard.Readable -or $guard.ProxyIssues.Count -or $guard.DnsIssues.Count -or
            $guard.LocationIssues.Count -or $guard.DeviceIssues.Count -or (-not $LocalCheck -and $guard.WebRtcIssues.Count)) {
            $row.Status='review';$row.Reason='代理、DNS 或隐私设置缺失或有冲突。请查看安心灯详情。'
            return [pscustomobject]$row
        }
        $row.Port=$guard.Port
        if ($LocalCheck) {
            $row.Status='local';$row.Reason='仅可打开本机诊断页，未验证联网条件。'
            return [pscustomobject]$row
        }
        $policy=Get-ProxyOnlyRuntimeCoverage -ExecutablePaths @($FirefoxPath) -AppIds @('Firefox')
        $row.Firewall=$policy.Status
        if ($row.Firewall -ne 'pass' -and ($row.Firewall -ne 'absent' -or $RequireFirewall)) {
            if ($row.Firewall -in 'absent','review') {$row.Status='review'}
            $row.Reason='无法验证 Firefox 程序防火墙保护。请在安心灯检查实际程序路径及 IPv4、IPv6 规则。'
            return [pscustomobject]$row
        }
        $listener=Get-ClaudeProxyListener -Port $guard.Port -DigiLinkPath $DigiLinkPath
        $row.Proxy=$listener.Status
        if ($listener.Status -ne 'pass') {
            $row.Status=$listener.Status; $row.Reason=$listener.Reason
            return [pscustomobject]$row
        }
        $row.Status='pass'
        $row.StartPage=Get-ClaudePreflightUrl
        $row.Reason=if ($policy.Status -eq 'absent') {'已核对专用配置与 DigiLink。未配置 Firefox 防火墙组。'} else {'已核对专用配置、DigiLink 监听和 Firefox 防火墙组。'}
    } catch {}
    return [pscustomobject]$row
}
