# Offline, read-only inventory for the validated dedicated profile. Never report
# file names, origins, extension IDs, permission strings or native exceptions.
function Get-ClaudeAuditFile([string]$Path,[int]$MaxBytes) {
    $file=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($file -isnot [IO.FileInfo] -or $file.Length -gt $MaxBytes -or
        ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $file.LinkType -eq 'HardLink') {throw 'Unsafe file'}
    return $file
}

function Read-ClaudeAuditBytes([string]$Path,[int]$MaxBytes) {
    $file=Get-ClaudeAuditFile $Path $MaxBytes
    $stream=[IO.File]::Open($Path,'Open','Read','ReadWrite, Delete')
    try {
        if ($stream.Length -ne $file.Length -or $file.Length -eq 0) {throw 'File changed'}
        $bytes=[byte[]]::new($file.Length)
        $offset=0
        while ($offset -lt $bytes.Length) {
            $n=$stream.Read($bytes,$offset,$bytes.Length-$offset)
            if (-not $n) {throw 'Short read'}
            $offset+=$n
        }
        if ($stream.Length -ne $bytes.Length) {throw 'File changed'}
    } finally {$stream.Dispose()}
    $after=Get-ClaudeAuditFile $Path $MaxBytes
    if ($after.Length -ne $file.Length -or $after.LastWriteTimeUtc -ne $file.LastWriteTimeUtc) {throw 'File changed'}
    return ,$bytes
}

function Get-ClaudeExtensionAudit([string]$Directory) {
    $bytes=Read-ClaudeAuditBytes (Join-Path $Directory 'extensions.json') 8MB
    $text=[Text.UTF8Encoding]::new($false,$true).GetString($bytes).TrimStart([char]0xfeff)
    if (-not $text.TrimStart().StartsWith('{')) {throw 'Invalid extension inventory'}
    $data=ConvertFrom-Json -InputObject $text -ErrorAction Stop
    if ($data.addons -isnot [array]) {throw 'Missing extension list'}
    $active=0; $proxy=0; $unknown=0
    foreach ($item in $data.addons) {
        if ($item.type -isnot [string] -or -not $item.type.Trim()) {$unknown++; continue}
        if ($item.type -cne 'extension') {continue}
        if ($item.active -isnot [bool]) {$unknown++; continue}
        if (-not $item.active) {continue}
        # Exclude only Firefox's own bundled locations. Do not trust an add-on
        # name or a publisher-supplied display string to establish identity.
        if ($item.location -cin 'app-builtin','app-builtin-addons','app-system-defaults') {continue}
        $active++
        $declared=$false
        $partial=$item.location -isnot [string] -or -not $item.location.Trim()
        foreach ($field in 'userPermissions','requestedPermissions','optionalPermissions') {
            if (-not $item.PSObject.Properties[$field]) {
                if ($field -eq 'userPermissions') {$partial=$true}
                continue
            }
            $block=$item.$field
            if ($null -eq $block -or $block.GetType().FullName -ne 'System.Management.Automation.PSCustomObject' -or
                $block.permissions -isnot [array]) {$partial=$true; continue}
            foreach ($permission in $block.permissions) {
                if ($permission -isnot [string] -or -not $permission.Trim()) {$partial=$true; continue}
                if ($permission -ceq 'proxy') {$declared=$true}
            }
        }
        if ($declared) {$proxy++}
        if ($partial) {$unknown++}
    }
    $status=if ($proxy) {'review'} elseif ($unknown) {'unknown'} else {'pass'}
    $summary=if ($proxy) {"有 $proxy 个启用的扩展声明代理权限（含可选权限），需核对实际授权。"}
        elseif ($unknown) {'部分扩展记录不完整，无法确认代理权限。'}
        else {'未发现已启用的非内置扩展声明代理权限。'}
    return [pscustomobject]@{Status=$status;Summary=$summary;Evidence=@("启用的非内置扩展 $active，声明代理权限 $proxy，记录不完整 $unknown")}
}

function Initialize-ClaudePermissionReader {
    if ('ClaudeSafety.LocationGrants' -as [type]) {return}
    Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace ClaudeSafety {
    // Native SQLite sees only a bounded, pinned memory snapshot. Never pass a
    // disk path to the library, acquire browser locks, or create SQLite sidecars.
    public static class LocationGrants {
        private const string Lib="winsqlite3.dll";
        [DllImport(Lib, CallingConvention=CallingConvention.Cdecl), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int sqlite3_open_v2(string name, out IntPtr db, int flags, IntPtr vfs);
        [DllImport(Lib, CallingConvention=CallingConvention.Cdecl), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int sqlite3_deserialize(IntPtr db, string schema, IntPtr data, long n, long capacity, uint flags);
        [DllImport(Lib, CallingConvention=CallingConvention.Cdecl), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int sqlite3_exec(IntPtr db, string sql, IntPtr cb, IntPtr arg, IntPtr err);
        [DllImport(Lib, CallingConvention=CallingConvention.Cdecl), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int sqlite3_prepare_v2(IntPtr db, string sql, int length, out IntPtr stmt, IntPtr tail);
        [DllImport(Lib, CallingConvention=CallingConvention.Cdecl), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int sqlite3_step(IntPtr stmt);
        [DllImport(Lib, CallingConvention=CallingConvention.Cdecl), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern long sqlite3_column_int64(IntPtr stmt, int column);
        [DllImport(Lib, CallingConvention=CallingConvention.Cdecl), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int sqlite3_finalize(IntPtr stmt);
        [DllImport(Lib, CallingConvention=CallingConvention.Cdecl), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int sqlite3_close(IntPtr db);
        private static long Scalar(IntPtr db, string sql) {
            IntPtr stmt=IntPtr.Zero;
            try {
                if (sqlite3_prepare_v2(db,sql,-1,out stmt,IntPtr.Zero)!=0 || sqlite3_step(stmt)!=100)
                    throw new InvalidOperationException();
                long n=sqlite3_column_int64(stmt,0);
                if (sqlite3_step(stmt)!=101) throw new InvalidOperationException();
                return n;
            } finally { if (stmt!=IntPtr.Zero) sqlite3_finalize(stmt); }
        }
        public static long Count(byte[] bytes) {
            IntPtr db=IntPtr.Zero;
            var pin=GCHandle.Alloc(bytes,GCHandleType.Pinned);
            try {
                if (sqlite3_open_v2(":memory:",out db,6,IntPtr.Zero)!=0 ||
                    sqlite3_deserialize(db,"main",pin.AddrOfPinnedObject(),bytes.Length,bytes.Length,4)!=0 ||
                    sqlite3_exec(db,"PRAGMA trusted_schema=OFF; PRAGMA temp_store=MEMORY; PRAGMA query_only=ON;",
                                  IntPtr.Zero,IntPtr.Zero,IntPtr.Zero)!=0)
                    throw new InvalidOperationException();
                if (Scalar(db,"SELECT COUNT(*) FROM sqlite_master WHERE name='moz_perms' AND type='table' AND upper(sql) LIKE 'CREATE TABLE %'")!=1)
                    throw new InvalidOperationException();
                // Count saved allow entries, including any stale grants. Never
                // select origins or infer use or an effective browser decision.
                return Scalar(db,"SELECT CASE WHEN COUNT(CASE WHEN typeof(type)<>'text' OR (type='geo' AND typeof(permission)<>'integer') THEN 1 END)>0 THEN -1 ELSE COUNT(CASE WHEN type='geo' AND permission=1 THEN 1 END) END FROM moz_perms NOT INDEXED");
            } finally {
                if (db!=IntPtr.Zero) sqlite3_close(db);
                pin.Free();
            }
        }
    }
}
'@
}

function Assert-ClaudeAuditJournal([string]$Database) {
    # A standalone file can omit committed grants while a WAL exists. Decline
    # the snapshot instead of merging sidecars or altering an open browser.
    foreach ($suffix in '-wal','-journal') {
        $path=$Database+$suffix
        if (Test-Path -LiteralPath $path -ErrorAction Stop) {$null=Get-ClaudeAuditFile $path 0}
    }
}

function Get-ClaudeLocationGrantAudit([string]$Directory) {
    $path=Join-Path $Directory 'permissions.sqlite'
    Initialize-ClaudePermissionReader
    Assert-ClaudeAuditJournal $path
    $bytes=Read-ClaudeAuditBytes $path 16MB
    Assert-ClaudeAuditJournal $path
    if ($bytes.Length -lt 512 -or $bytes[18] -ne 1 -or $bytes[19] -ne 1) {throw 'Unsupported SQLite journal mode'}
    $count=[ClaudeSafety.LocationGrants]::Count($bytes)
    if ($count -lt 0) {throw 'Invalid permission record'}
    $status=if ($count) {'review'} else {'pass'}
    $summary=if ($count) {"已保存 $count 条允许定位的记录，需核对是否仍有效。"} else {'未发现已保存的站点定位允许记录。'}
    return [pscustomobject]@{Status=$status;Summary=$summary;Evidence=@("保存的定位允许记录 $count")}
}

function Get-ClaudeFirefoxLocalAudit {
    param([string]$ProfilePath)
    $result=[pscustomobject]@{
        Extensions=[pscustomobject]@{Status='unknown';Summary='未能完整读取专用配置中的扩展清单。';Evidence=@()}
        Location=[pscustomobject]@{Status='unknown';Summary='定位授权记录缺失、占用或无法核实。关闭专用窗口后可重查。';Evidence=@()}
    }
    try {
        if ($ProfilePath -notmatch '^[a-z]:\\[^:"%*?<>|\x00-\x1f]+$' -or $ProfilePath -match '\\(\.{1,2}|[^\\]*[ .])(?:\\|$)') {return $result}
        $path=[IO.Path]::GetFullPath($ProfilePath).TrimEnd('\')
        if ($path.Length -lt 4 -or [IO.DriveInfo]::new($path.Substring(0,3)).DriveType -ne 'Fixed') {return $result}
        $item=[IO.DirectoryInfo]::new($path)
        while ($item) {
            if (-not $item.Exists -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {return $result}
            $item=$item.Parent
        }
    } catch {return $result}
    try {$result.Extensions=Get-ClaudeExtensionAudit $path} catch {}
    try {$result.Location=Get-ClaudeLocationGrantAudit $path} catch {}
    return $result
}
