# Windows offline native SQLite fixtures. No browser, live profile or network.
$ErrorActionPreference='Stop'
$skill=Join-Path (Split-Path $PSScriptRoot -Parent) 'claude-safety-check'
. (Join-Path $skill 'scripts\FirefoxAudit.ps1')
function Assert-FirefoxAudit([bool]$Ok,[string]$Label) {
    if (-not $Ok) {throw "Failed: $Label"}
    "PASS $Label"
}
if (-not ('ClaudeSafety.FixturePermissions' -as [type])) {
    Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace ClaudeSafety {
    public static class FixturePermissions {
        [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl, CharSet=CharSet.Unicode, ExactSpelling=true), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int sqlite3_open16(string path,out IntPtr db);
        [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int sqlite3_exec(IntPtr db,string sql,IntPtr cb,IntPtr arg,IntPtr err);
        [DllImport("winsqlite3.dll", CallingConvention=CallingConvention.Cdecl), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int sqlite3_close(IntPtr db);
        public static void Write(string path,string sql) {
            IntPtr db=IntPtr.Zero;
            try {
                if (sqlite3_open16(path,out db)!=0 ||
                    sqlite3_exec(db,sql,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero)!=0) throw new InvalidOperationException("Fixture failed");
            } finally { if (db!=IntPtr.Zero) sqlite3_close(db); }
        }
    }
}
'@
}
$dir=Join-Path ([IO.Path]::GetTempPath()) ('专用 Firefox '+[guid]::NewGuid().ToString('N'))
$json=Join-Path $dir 'extensions.json'
$db=Join-Path $dir 'permissions.sqlite'
$null=New-Item -ItemType Directory -Path $dir
try {
    $a=Get-ClaudeFirefoxLocalAudit $dir
    Assert-FirefoxAudit ($a.Extensions.Status -eq 'unknown' -and $a.Location.Status -eq 'unknown') 'missing records do not pass'
    foreach ($bad in @('','relative','\\host.invalid\profile',($dir+'\..\other'))) {
        $a=Get-ClaudeFirefoxLocalAudit $bad
        Assert-FirefoxAudit ($a.Extensions.Status -eq 'unknown' -and $a.Location.Status -eq 'unknown') 'unsafe path rejected'
    }
    $active='{"type":"extension","active":true,"id":"privateSecret","location":"app-profile","userPermissions":{"permissions":["tabs"],"origins":["https://private.invalid"]}}'
    $proxy=$active.Replace('"tabs"','"proxy"')
    $bundled='{"type":"extension","active":true,"location":"app-builtin-addons"}'
    $inactive=$proxy.Replace('true','false')
    $theme='{"type":"theme","active":true}'
    $clean='{"schemaVersion":37,"addons":['+($active,$inactive,$bundled,$theme -join ',')+']}'
    [IO.File]::WriteAllText($json,$clean)
    $a=Get-ClaudeFirefoxLocalAudit $dir
    Assert-FirefoxAudit ($a.Extensions.Status -eq 'pass' -and $a.Extensions.Evidence[0] -match '扩展 1，' -and $a.Location.Status -eq 'unknown') 'exclude builtins, themes and disabled extensions'
    foreach ($field in 'userPermissions','optionalPermissions','requestedPermissions') {
        $addon=$proxy.Replace('"userPermissions"','"'+$field+'"')
        [IO.File]::WriteAllText($json,'{"addons":['+$addon+']}')
        $a=Get-ClaudeFirefoxLocalAudit $dir
        Assert-FirefoxAudit ($a.Extensions.Status -eq 'review' -and $a.Extensions.Evidence[0] -match '代理权限 1') "proxy capability $field"
        Assert-FirefoxAudit (($a | ConvertTo-Json -Depth 4) -notmatch 'privateSecret|private.invalid|app-profile') 'no identifiers or origins in evidence'
    }
    foreach ($bad in @('{','[{"addons":[]}]','{}','{"addons":null}','{"addons":{}}','{"addons":[null]}',
           '{"addons":[{"type":"extension","active":"true"}]}','{"addons":[{"type":"extension","active":true,"location":"app-profile"}]}',
           ('{"addons":['+$active.Replace('["tabs"]','"tabs"')+']}'),
           ('{"addons":['+$active.Replace('["tabs"]','[null]')+']}'))) {
        [IO.File]::WriteAllText($json,$bad)
        Assert-FirefoxAudit ((Get-ClaudeFirefoxLocalAudit $dir).Extensions.Status -eq 'unknown') 'malformed or incomplete extension data'
    }
    [IO.File]::WriteAllText($json,'{"addons":[null,'+$proxy+']}')
    Assert-FirefoxAudit ((Get-ClaudeFirefoxLocalAudit $dir).Extensions.Status -eq 'review') 'confirmed proxy still flagged amidst incomplete data'
    [IO.File]::WriteAllText($json,$clean)
    [IO.File]::WriteAllBytes($db,[byte[]]::new(512))
    Assert-FirefoxAudit ((Get-ClaudeFirefoxLocalAudit $dir).Location.Status -eq 'unknown') 'corrupt permissions database'
    [IO.File]::Delete($db)
    [ClaudeSafety.FixturePermissions]::Write($db,'CREATE TABLE other (type TEXT,permission INTEGER);')
    Assert-FirefoxAudit ((Get-ClaudeFirefoxLocalAudit $dir).Location.Status -eq 'unknown') 'required permissions table absent'
    [ClaudeSafety.FixturePermissions]::Write($db,'CREATE VIEW moz_perms AS SELECT * FROM other;')
    Assert-FirefoxAudit ((Get-ClaudeFirefoxLocalAudit $dir).Location.Status -eq 'unknown') 'view cannot substitute permissions table'
    [ClaudeSafety.FixturePermissions]::Write($db,'DROP VIEW moz_perms; CREATE TABLE moz_perms(id INTEGER PRIMARY KEY,origin TEXT,type TEXT,permission INTEGER);')
    Assert-FirefoxAudit ((Get-ClaudeFirefoxLocalAudit $dir).Location.Status -eq 'pass') 'valid empty permissions table'
    [ClaudeSafety.FixturePermissions]::Write($db,"INSERT INTO moz_perms VALUES(1,'https://private.invalid','geo',2),(2,'https://private.invalid','camera',1);")
    Assert-FirefoxAudit ((Get-ClaudeFirefoxLocalAudit $dir).Location.Status -eq 'pass') 'geo deny and non-geo allow not counted'
    [ClaudeSafety.FixturePermissions]::Write($db,"INSERT INTO moz_perms VALUES(3,'https://private.invalid','geo',1),(4,'https://secret.invalid','geo',1);")
    $hash=(Get-FileHash -LiteralPath $db).Hash
    $holder=[IO.File]::Open($db,'Open','ReadWrite','ReadWrite')
    try {$a=Get-ClaudeFirefoxLocalAudit $dir} finally {$holder.Dispose()}
    Assert-FirefoxAudit ($a.Location.Status -eq 'review' -and $a.Location.Evidence[0] -match '记录 2') 'saved geo grants counted with another shared handle'
    Assert-FirefoxAudit (($a | ConvertTo-Json -Depth 4) -notmatch 'private.invalid|secret.invalid|https:|permissions.sqlite') 'only aggregate counts reported'
    Assert-FirefoxAudit ($hash -eq (Get-FileHash -LiteralPath $db).Hash -and @(Get-ChildItem -LiteralPath $dir -Force).Count -eq 2) 'source bytes unchanged and no sidecars created'
    foreach ($suffix in '-wal','-journal') {
        [IO.File]::WriteAllText($db+$suffix,'pending')
        $a=Get-ClaudeFirefoxLocalAudit $dir
        Assert-FirefoxAudit ($a.Location.Status -eq 'unknown' -and $a.Extensions.Status -eq 'pass') "never ignore pending $suffix"
        [IO.File]::Delete($db+$suffix)
    }
    $holder=[IO.File]::Open($db,'Open','Read','None')
    try {$a=Get-ClaudeFirefoxLocalAudit $dir} finally {$holder.Dispose()}
    Assert-FirefoxAudit ($a.Location.Status -eq 'unknown' -and $a.Extensions.Status -eq 'pass') 'exclusive lock yields unknown only for location'
    [ClaudeSafety.FixturePermissions]::Write($db,"UPDATE moz_perms SET permission=NULL WHERE type='geo';")
    Assert-FirefoxAudit ((Get-ClaudeFirefoxLocalAudit $dir).Location.Status -eq 'unknown') 'malformed geo record not counted as a clean audit'
    [ClaudeSafety.FixturePermissions]::Write($db,'DELETE FROM moz_perms; PRAGMA journal_mode=WAL;')
    Assert-FirefoxAudit ((Get-ClaudeFirefoxLocalAudit $dir).Location.Status -eq 'unknown') 'WAL database stays unknown even after checkpoint'
} finally {
    foreach ($file in @($json,$db,($db+'-wal'),($db+'-journal'),($db+'-shm'))) {
        if ([IO.File]::Exists($file)) {[IO.File]::Delete($file)}
    }
    [IO.Directory]::Delete($dir)
}
