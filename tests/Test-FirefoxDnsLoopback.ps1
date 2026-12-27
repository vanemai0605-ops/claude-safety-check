# Optional integration check. Only proves that Firefox gives the HTTPS hostname
# to a loopback proxy. It cannot prove the absence of DNS traffic on the wire.
[CmdletBinding()]
param(
    [string]$FirefoxPath = 'C:\Program Files\Mozilla Firefox\firefox.exe',
    [ValidateRange(5,120)][int]$TimeoutSeconds = 30
)
$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $FirefoxPath -PathType Leaf)) { throw 'Firefox not found.' }
$templatePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'claude-safety-check\assets\firefox\user.js'
# Match whole keys and refuse ambiguous templates before creating a profile.
$settings = [ordered]@{}
$pattern = '^user_pref\s*\(\s*"([A-Za-z0-9_.-]+)"\s*,\s*("[^"\\]*"|true|false|-?[0-9]+|__PROXY_PORT__)\s*\)\s*;$'
foreach ($line in [IO.File]::ReadAllLines($templatePath)) {
    $line = $line.Trim()
    if (-not $line -or $line.StartsWith('//')) { continue }
    $entry = [regex]::Match($line, $pattern)
    if (-not $entry.Success -or $settings.Contains($entry.Groups[1].Value)) { throw 'Ambiguous Firefox probe template.' }
    $settings[$entry.Groups[1].Value] = $entry.Groups[2].Value
}
if ($settings['browser.startup.homepage'] -notmatch '^".*"$' -or $settings['browser.startup.page'] -notin '0','1') {
    throw 'Missing or invalid Firefox startup settings.'
}
$settings['browser.startup.homepage'] = '"about:blank"'
$settings['browser.startup.page'] = '0'
$prefs = ($settings.GetEnumerator() | ForEach-Object { 'user_pref("' + $_.Key + '", ' + $_.Value + ');' }) -join "`n"
foreach ($required in @(
    'user_pref("network.dns.disabled", true);',
    'user_pref("network.dns.disablePrefetch", true);',
    'user_pref("network.dns.disablePrefetchFromHTTPS", true);',
    'user_pref("network.proxy.type", 1);',
    'user_pref("network.proxy.http", "127.0.0.1");',
    'user_pref("network.proxy.http_port", __PROXY_PORT__);',
    'user_pref("network.proxy.ssl", "127.0.0.1");',
    'user_pref("network.proxy.ssl_port", __PROXY_PORT__);',
    'user_pref("network.proxy.failover_direct", false);',
    'user_pref("network.proxy.allow_bypass", false);'
)) {
    if (-not $prefs.Contains($required)) { throw "Unexpected proxy template. Missing $required" }
}
if ($prefs.Contains('://')) { throw 'Remove live URLs from the test profile before launching Firefox.' }

# Suppress background probes in the disposable profile. Keep the template's
# resolver settings unchanged. The local proxy never forwards any requests.
$prefs += @'

user_pref("browser.startup.homepage_override.mstone", "ignore");
user_pref("browser.newtabpage.enabled", false);
user_pref("network.captive-portal-service.enabled", false);
user_pref("network.connectivity-service.enabled", false);
user_pref("app.normandy.enabled", false);
user_pref("extensions.update.enabled", false);
user_pref("media.gmp-manager.updateEnabled", false);
user_pref("services.settings.server", "data:,");
'@

$id = [guid]::NewGuid().ToString('N')
$name = "dns-$id.invalid"
$temp = (Resolve-Path -LiteralPath ([IO.Path]::GetTempPath())).ProviderPath
$folder = Join-Path $temp "ClaudeSafe-DNS-$id"
$proxy = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
$rejection = [Text.Encoding]::ASCII.GetBytes("HTTP/1.1 502 Bad Gateway`r`nConnection: close`r`nContent-Length: 0`r`n`r`n")
$seen = $false
$process = $null
New-Item -ItemType Directory -Path $folder | Out-Null
try {
    $proxy.Start()
    $prefs = $prefs.Replace('__PROXY_PORT__', [string]$proxy.LocalEndpoint.Port)
    [IO.File]::WriteAllText((Join-Path $folder 'user.js'), $prefs)
    $arguments = "--headless --no-remote --profile `"$folder`" --screenshot `"$folder\test.png`" https://$name/"
    $process = Start-Process -FilePath $FirefoxPath -ArgumentList $arguments -PassThru -WindowStyle Hidden
    $clock = [Diagnostics.Stopwatch]::StartNew()
    while ($clock.Elapsed.TotalSeconds -lt $TimeoutSeconds -and -not $process.HasExited) {
        if (-not $proxy.Pending()) { Start-Sleep -Milliseconds 40; continue }
        $client = $proxy.AcceptTcpClient()
        try {
            $stream = $client.GetStream()
            $stream.ReadTimeout = 800
            $reader = [IO.StreamReader]::new($stream, [Text.Encoding]::ASCII)
            $line = $reader.ReadLine()
            if ($line -cmatch ('^CONNECT ' + [regex]::Escape($name) + ':443 HTTP/1\.[01]$')) { $seen = $true }
            while ($reader.ReadLine()) { } # Consume headers, without logging them.
            $stream.Write($rejection, 0, $rejection.Length)
        } catch [IO.IOException] {
            # Firefox may open and cancel extra background connections.
        } finally { $client.Dispose() }
    }
    if (-not $seen) { throw 'No matching HTTPS CONNECT was observed at the mock proxy.' }
    [pscustomobject]@{ Result='PASS'; Observation="CONNECT ${name}:443"; Forwarded=$false; DnsLeakTested=$false }
} finally {
    $proxy.Stop()
    if ($process -and -not $process.HasExited) {
        $process.Kill() # Only the process handle returned by this test.
        [void]$process.WaitForExit(3000)
    }
    $created = Get-Item -LiteralPath $folder
    if (($created.FullName -eq $folder) -and ($created.Parent.FullName -eq $temp.TrimEnd('\')) -and
        -not ($created.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        try { Remove-Item -LiteralPath $created.FullName -Recurse -Force }
        catch { Write-Warning "Could not remove temporary test profile: $folder" }
    }
}
