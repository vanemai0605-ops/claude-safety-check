# Windows PowerShell 5.1. No live profile, network access or browser needed.
$ErrorActionPreference='Stop'
$skill=Join-Path (Split-Path $PSScriptRoot -Parent) 'claude-safety-check'
. (Join-Path $skill 'scripts\FirefoxGuard.ps1')
$template=[IO.File]::ReadAllText((Join-Path $skill 'assets\firefox\user.js')).Replace('__PROXY_PORT__','7892')
$dir=Join-Path ([IO.Path]::GetTempPath()) ('FirefoxGuard-' + [guid]::NewGuid().ToString('N'))
$js=Join-Path $dir 'user.js'
$saved=Join-Path $dir 'prefs.js'
$lockFile=Join-Path $dir 'parent.lock'
function Assert-Guard([bool]$ok, [string]$label) {
    if(-not $ok){throw "Failed: $label"}
    "PASS $label"
}
New-Item -ItemType Directory -Path $dir | Out-Null
try {
    Assert-Guard (-not (Get-ClaudeFirefoxGuard $dir).Readable) 'missing profile'
    [IO.File]::WriteAllText($js,$template)
    $guard=Get-ClaudeFirefoxGuard $dir
    Assert-Guard ($guard.Readable -and $guard.Port -eq 7892 -and
        ($guard.DnsIssues.Count+$guard.WebRtcIssues.Count+$guard.ProxyIssues.Count+$guard.LocationIssues.Count+$guard.DeviceIssues.Count) -eq 0) 'clean template'
    foreach($case in @(
        @('https://ip.net.coffee/claude/','https://claude.ai/','StartupIssues'),
        @('browser.startup.page", 1','browser.startup.page", 3','StartupIssues'),
        @('resume_session_once", false','resume_session_once", true','StartupIssues'),
        @('resume_from_crash", false','resume_from_crash", true','StartupIssues'),
        @('network.dns.disabled", true','network.dns.disabled", false','DnsIssues'),
        @('network.dns.disabled", true','network.dns.disabled", "true"','DnsIssues'),
        @('network.dns.disablePrefetchFromHTTPS','unrelated','DnsIssues'),
        @('network.dns.disablePrefetch", true','network.dns.disablePrefetch", false','DnsIssues'),
        @('network.proxy.type", 1','network.proxy.type", 0','ProxyIssues'),
        @('ssl_port", 7892','ssl_port", 7890','ProxyIssues'),
        @('7892','65536','ProxyIssues'),
        @('7892','0','ProxyIssues'),
        @('127.0.0.1','example.invalid','ProxyIssues'),
        @('localhost, 127.0.0.1','localhost, example.invalid','ProxyIssues'),
        @('failover_direct", false','failover_direct", true','ProxyIssues'),
        @('allow_bypass", false','allow_bypass", true','ProxyIssues'),
        @('share_proxy_settings", true','share_proxy_settings", false','ProxyIssues'),
        @('geo.enabled", false','geo.enabled", true','LocationIssues'),
        @('user_pref("geo.enabled"','// user_pref("geo.enabled"','LocationIssues'),
        @('default.geo", 2','default.geo", 0','LocationIssues'),
        @('default.camera", 2','default.camera", 1','DeviceIssues'),
        @('default.microphone", 2','default.microphone", 0','DeviceIssues'),
        @('default.desktop-notification", 2','default.desktop-notification", 1','DeviceIssues'),
        @('peerconnection.enabled", false','peerconnection.enabled", true','WebRtcIssues')
    )){
        [IO.File]::WriteAllText($js,$template.Replace($case[0],$case[1]))
        $field=$case[2]
        Assert-Guard ((Get-ClaudeFirefoxGuard $dir).$field.Count -gt 0) "reject $($case[1])"
    }
    [IO.File]::WriteAllText($js,$template+"`n"+'user_pref("network.dns.disabled", false);')
    Assert-Guard ((Get-ClaudeFirefoxGuard $dir).DnsIssues.Count -gt 0) 'duplicate values'
    [IO.File]::WriteAllText($js,$template)
    [IO.File]::WriteAllText($saved,'user_pref("network.dns.disabled", false);')
    Assert-Guard ((Get-ClaudeFirefoxGuard $dir).DnsIssues.Count -gt 0) 'conflicting saved setting'
    [IO.File]::WriteAllText($saved,'user_pref("geo.enabled", true);')
    Assert-Guard ((Get-ClaudeFirefoxGuard $dir).LocationIssues.Count -gt 0) 'conflicting saved location'
    [IO.File]::WriteAllText($saved,'user_pref("permissions.default.microphone", 0);')
    Assert-Guard ((Get-ClaudeFirefoxGuard $dir).DeviceIssues.Count -gt 0) 'conflicting saved microphone'
    [IO.File]::WriteAllText($saved,'// user_pref("permissions.default.microphone", 0);')
    Assert-Guard ((Get-ClaudeFirefoxGuard $dir).DeviceIssues.Count -eq 0) 'commented override ignored'
    [IO.File]::WriteAllText($saved,'user_pref("network.proxy.type", 1); user_pref("network.proxy.type", 0);')
    Assert-Guard (-not (Get-ClaudeFirefoxGuard $dir).Readable) 'multiple statements refused'
    [IO.File]::WriteAllText($saved,'')
    [IO.File]::WriteAllText($js,"/*`n"+$template+"`n*/")
    Assert-Guard (-not (Get-ClaudeFirefoxGuard $dir).Readable) 'block comments do not produce false passes'
    $locked=[IO.File]::Open($lockFile,'CreateNew','Write','None')
    try { Assert-Guard ((Get-ClaudeFirefoxSession $dir) -eq 'locked') 'active profile' }
    finally { $locked.Dispose() }
    Assert-Guard ((Get-ClaudeFirefoxSession $dir) -in @('idle','other')) 'stale lock'
} finally {
    foreach($path in $js,$saved,$lockFile){ if(Test-Path -LiteralPath $path){Remove-Item -LiteralPath $path} }
    [IO.Directory]::Delete($dir)
}
