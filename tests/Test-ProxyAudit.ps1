#Requires -Version 5.1
# Synthetic settings only. Never read the actual registry, environment or network.
$ErrorActionPreference='Stop'
$folder=Join-Path (Split-Path $PSScriptRoot -Parent) 'claude-safety-check\scripts'
. (Join-Path $folder 'Collector.Common.ps1')
. (Join-Path $folder 'ProxyAudit.ps1')
function Assert-ProxyAudit([bool]$Pass,[string]$Name) {
    if (-not $Pass) {throw "Failed $Name"}
    "PASS $Name"
}
function Get-ItemProperty {
    [CmdletBinding()]param($LiteralPath,$Name)
    if ($Name -ne 'Value') {throw 'fixtureSecret'}
    $level=if ($LiteralPath.EndsWith('\NonPackaged')) {'desktop'} elseif ($LiteralPath.StartsWith('HKLM:\')) {'device'} else {'user'}
    if ($script:location[$level] -eq 'throw') {throw 'fixtureSecret'}
    [pscustomobject]@{Value=$script:location[$level]}
}
function Read-ClaudeLocationAccess {
    if($script:access -eq 'throw'){throw 'fixtureSecret'}
    return $script:access
}
$script:location=@{device='Deny';user='Allow';desktop='Allow'}
$script:access='DeniedBySystem'
$l=Get-ClaudeLocationAudit
Assert-ProxyAudit ($l.Status -eq 'pass' -and $l.Summary -match '拒绝' -and $l.Evidence.Count -eq 3) 'device deny corroborated by access check'
Assert-ProxyAudit (-not $l.Manual -and -not $l.Binding) 'verified denial stays automatic'
$script:location.user='throw'
Assert-ProxyAudit ((Get-ClaudeLocationAudit).Status -eq 'pass') 'device deny plus system denial, independent of child'
$script:location.device='Allow'
$script:access='Allowed'
Assert-ProxyAudit ((Get-ClaudeLocationAudit).Status -eq 'unknown') 'missing child does not pass when enabled'
$script:location.user='Allow'
Assert-ProxyAudit ((Get-ClaudeLocationAudit).Status -eq 'review') 'all permissions corroborated'
Assert-ProxyAudit (-not (Get-ClaudeLocationAudit).Manual) 'confirmed access cannot be overridden'
foreach($item in 'DeniedBySystem','DeniedByUser','Unspecified','Unknown','throw','fixtureSecret',@('Allowed','DeniedByUser')){
    $script:access=$item
    $l=Get-ClaudeLocationAudit
    Assert-ProxyAudit ($l.Manual -and $l.Binding -cmatch '\A[0-9a-f]{64}\z') 'manual switch check available with no grant'
    Assert-ProxyAudit ($l.Status -eq 'unknown' -and $l.Summary -notmatch '已开启' -and ($l|ConvertTo-Json) -notmatch 'fixtureSecret') "saved Allow cannot overrule missing or denied access $item"
}
$script:access='DeniedBySystem'
$first=(Get-ClaudeLocationAudit).Binding
$script:access='DeniedByUser'
Assert-ProxyAudit ($first -cne (Get-ClaudeLocationAudit).Binding) 'effective permission change expires confirmation'
$script:access='DeniedBySystem'
$script:location.desktop='Deny'
Assert-ProxyAudit ($first -cne (Get-ClaudeLocationAudit).Binding) 'saved permission change expires confirmation'
$script:access='Allowed'
Assert-ProxyAudit (-not (Get-ClaudeLocationAudit).Manual) 'ambiguous grant cannot be confirmed as off'
Assert-ProxyAudit ((Get-ClaudeLocationAudit).Status -eq 'unknown') 'contradictory desktop record'
$script:location.device='Deny'
Assert-ProxyAudit ((Get-ClaudeLocationAudit).Status -eq 'unknown') 'allowed process contradicts saved device deny'
$script:access='Unspecified'
Assert-ProxyAudit ((Get-ClaudeLocationAudit).Status -eq 'unknown') 'no effective status cannot prove a pass'
$script:location.device='fixtureSecret'
$l=Get-ClaudeLocationAudit
Assert-ProxyAudit ($l.Status -eq 'unknown' -and ($l|ConvertTo-Json) -notmatch 'fixtureSecret') 'unrecognized location values excluded'
$query=(Get-Content -Raw -LiteralPath (Join-Path $folder 'ProxyAudit.ps1') -Encoding UTF8)
Assert-ProxyAudit ($query -notmatch 'RequestAccessAsync|GetGeopositionAsync|GetGeolocationAsync|Set-ItemProperty|SetValue\(') 'no location prompt, positioning or registry write'

$script:user=@{}
$script:machine=@{}
function Read-ClaudeProxyVariables([string]$Scope) {
    if ($Scope -eq 'User') {return $script:user}
    if ($Scope -eq 'Machine') {return $script:machine}
    throw 'fixtureSecret'
}
$direct="Current WinHTTP proxy settings:`r`n`r`n    Direct access (no proxy server)."
$cn="当前的 WinHTTP 代理服务器设置:`n   直接访问(没有代理服务器)。"
$net=[pscustomobject]@{ProxyEnable=1;ProxyServer='127.0.0.1:7892';ProxyOverride='';AutoConfigURL=''}
$options=@{Settings=$net;WinHttp=$cn;Variables=@{};Port=7892}
function Read-FixtureProxy {
    $result=Get-ClaudeProxyAudit @options
    if ($result -is [array] -or ($result|ConvertTo-Json -Depth 4) -match 'fixtureSecret|\.invalid|://|127\.0\.0\.1|203\.0\.113') {throw 'A private setting was exposed'}
    return $result
}
$r=Read-FixtureProxy
Assert-ProxyAudit ($r.Layers.Status -eq 'pass' -and $r.Bypass.Status -eq 'pass' -and $r.Binding -cmatch '^[a-f0-9]{64}$') 'Chinese WinHTTP Direct is neutral'
$base=$r.Binding
$options.WinHttp=$direct
Assert-ProxyAudit ((Read-FixtureProxy).Binding -eq $base) 'same direct setting with English localization'
$net.ProxyOverride='localhost;127.*;10.*;192.168.*;172.16.*;172.17.*;172.18.*;172.19.*;172.2*;172.30.*;172.31.*;<local>;::1;172.20.*;172.21.*;172.22.*;172.23.*;'
$r=Read-FixtureProxy
Assert-ProxyAudit ($r.Layers.Status -eq 'pass' -and $r.Bypass.Status -eq 'review' -and ($r.Bypass.Evidence -join ' ') -match '17 条 · 待核对 1 条' -and ($r.Bypass.Evidence -join ' ') -match '172\.2\*') '17 Windows exceptions include wide 172.2*'
Assert-ProxyAudit ($r.Binding -and $r.Binding -ne $base) 'active bypass settings bind current context'
$net.ProxyOverride='172.16.*;172.20.*;172.29.*;172.31.*;10.1.1.2;127.0.0.1;192.168.1.1'
Assert-ProxyAudit ((Read-FixtureProxy).Bypass.Status -eq 'pass') 'anchored private networks'
foreach ($item in '172.32.*','172.1*','*','*.fixtureSecret.invalid','203.0.113.2','192.168.evil.invalid','10.0.0.1.evil.invalid') {
    $net.ProxyOverride=$item
    Assert-ProxyAudit ((Read-FixtureProxy).Bypass.Status -eq 'review') 'external, overly broad or unknown bypass'
}
$net.ProxyEnable=0
Assert-ProxyAudit ((Read-FixtureProxy).Bypass.Status -eq 'pass') 'inactive exceptions not flagged'
$net.ProxyEnable=1
$net.ProxyOverride=''
$net.AutoConfigURL='https://fixtureSecret.invalid/path'
$r=Read-FixtureProxy
Assert-ProxyAudit ($r.Layers.Status -eq 'review' -and $r.Binding -ne $base) 'PAC link not fetched or disclosed'
$net.AutoConfigURL=''
$net.ProxyServer='http=127.0.0.1:7892;https=127.0.0.1:7892'
Assert-ProxyAudit ((Read-FixtureProxy).Layers.Status -eq 'pass') 'two matching endpoints'
foreach ($endpoint in '127.0.0.1:7893','http=127.0.0.1:7892','http=127.0.0.1:7892;https=127.0.0.1:7893','127.0.0.1:7892@fixtureSecret.invalid','127.0.0.10:7892') {
    $net.ProxyServer=$endpoint
    Assert-ProxyAudit ((Read-FixtureProxy).Layers.Status -eq 'review') 'mismatched proxy, userinfo or incomplete protocol set'
}
$net.ProxyServer='127.0.0.1:7892'
$options.WinHttp="Proxy Server(s) :  127.0.0.1:7892`nBypass List : (none)"
Assert-ProxyAudit ((Read-FixtureProxy).Layers.Status -eq 'pass') 'matching WinHTTP proxy'
$options.WinHttp="代理服务器:  127.0.0.1:7893`n绕过列表     :  *.fixtureSecret.invalid"
$r=Read-FixtureProxy
Assert-ProxyAudit ($r.Layers.Status -eq 'review' -and $r.Bypass.Status -eq 'review') 'WinHTTP mismatch and bypass handled independently'
foreach ($wh in '','Error: fixtureSecret','Invalid Direct access (no proxy server).',"$direct`nProxy Server(s) : fixtureSecret.invalid",'????:') {
    $options.WinHttp=$wh
    $r=Read-FixtureProxy
    Assert-ProxyAudit ($r.Layers.Status -eq 'unknown' -and $r.Bypass.Status -eq 'unknown' -and -not $r.Binding) 'unreadable WinHTTP cannot pass'
}
$options.WinHttp=$direct
$options.Variables=@{HTTPS_PROXY='http://127.0.0.1:7892'}
$r=Read-FixtureProxy
Assert-ProxyAudit ($r.Layers.Status -eq 'pass' -and $r.Binding -ne $base) 'matching process URL'
$options.Variables=@{HTTP_PROXY='http://user:fixtureSecret@fixtureSecret.invalid'}
Assert-ProxyAudit ((Read-FixtureProxy).Layers.Status -eq 'review') 'different process proxy'
$options.Variables=@{}
$script:user=@{ALL_PROXY='socks5://fixtureSecret.invalid'}
$r=Read-FixtureProxy
Assert-ProxyAudit ($r.Layers.Status -eq 'review' -and $r.Binding -ne $base) 'user proxy mismatch'
$script:user=@{}
$script:machine=@{NO_PROXY='localhost,*.fixtureSecret.invalid'}
$r=Read-FixtureProxy
Assert-ProxyAudit ($r.Bypass.Status -eq 'review' -and $r.Layers.Status -eq 'pass' -and $r.Binding -ne $base) 'machine NO_PROXY bypass'
$script:machine=$null
$r=Read-FixtureProxy
Assert-ProxyAudit ($r.Layers.Status -eq 'unknown' -and $r.Bypass.Status -eq 'unknown' -and -not $r.Binding) 'unavailable environment scope'
$script:machine=@{}
$options.Port=0
$r=Read-FixtureProxy
Assert-ProxyAudit ($r.Layers.Status -eq 'unknown' -and -not $r.Binding) 'unknown dedicated port'
$options.Port=7892
$options.Settings=$null
$r=Read-FixtureProxy
Assert-ProxyAudit ($r.Layers.Status -eq 'unknown' -and $r.Bypass.Status -eq 'unknown' -and -not $r.Binding) 'missing Windows settings'
$options.Settings=@{ProxyEnable=1;ProxyOverride=@('fixtureSecret')}
$r=Read-FixtureProxy
Assert-ProxyAudit ($r.Layers.Status -eq 'unknown' -and $r.Bypass.Status -eq 'unknown' -and -not $r.Binding) 'invalid Windows setting type'
