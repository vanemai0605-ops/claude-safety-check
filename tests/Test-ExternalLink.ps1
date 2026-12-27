# All handoff requests and responses are memory streams, never browser or TCP.
$ErrorActionPreference='Stop'
$scriptFile=Join-Path (Split-Path $PSScriptRoot -Parent) 'claude-safety-check\scripts\Test-ExternalLink.ps1'
$result=. $scriptFile -SelfTest
function Assert-Handoff([bool]$ok,[string]$label) {
    if (-not $ok) {throw "Failed: $label"}
    "PASS $label"
}
Assert-Handoff ($result -like 'PASS*') 'self-test returns without opening a browser'
$token='ab1234567890cd123456789012345678'
$port=45678
$request="GET /$token HTTP/1.1`r`nHost: 127.0.0.1:$port`r`nUser-Agent: PRIVATE_AGENT`r`n`r`n"
function Test-HandoffRequest([string]$Text,[int]$Timeout=1000) {
    $stream=[IO.MemoryStream]::new([Text.Encoding]::ASCII.GetBytes($Text))
    try {Read-ClaudeHandoffRequest $stream $port $token $Timeout} finally {$stream.Dispose()}
}
foreach ($example in @(
    @('Mozilla/5.0 Firefox/151.0','Firefox'),
    @('Chrome/145.0 Safari/537.36 Edg/145.2','Edge'),
    @('Chrome/145.0 Safari/537.36','Chrome'),
    @('Chrome/100 OPR/60','其他'),
    @('PRIVATE_AGENT <script>private</script>','其他')
)) {
    $family=Test-HandoffRequest $request.Replace('PRIVATE_AGENT',$example[0])
    Assert-Handoff ($family -ceq $example[1]) "browser classification $($example[1])"
    $output=[IO.MemoryStream]::new()
    try {
        Send-ClaudeHandoffPage $output $family
        $reply=[Text.Encoding]::UTF8.GetString($output.ToArray())
        $head,$body=$reply -split "`r`n`r`n",2
        Assert-Handoff ($head -match 'Content-Length: (\d+)' -and [int]$Matches[1] -eq [Text.Encoding]::UTF8.GetByteCount($body)) 'UTF-8 content length'
        Assert-Handoff ($head.Contains("default-src 'none'") -and $head.Contains("script-src 'none'") -and $head.Contains("frame-ancestors 'none'") -and $head.Contains('Cache-Control: no-store')) 'CSP, frame and cache restrictions'
        Assert-Handoff ($body.Contains($family) -and $body.Contains('普通 HTTP') -and $body.Contains('邮箱') -and $body -notmatch 'PRIVATE_AGENT|<script|https?://|127\.0\.0\.1|ab123456') 'fixed page no user input, URL or script'
        if ($family -eq 'Firefox') {
            Assert-Handoff ($body.Contains('当前窗口') -and $body.Contains('about:support') -and $body.Contains('ClaudeSafe')) 'check dedicated profile in same window'
        } else {Assert-Handoff ($body.Contains('不要在这个窗口继续登录')) 'do not log in to wrong browser'}
    } finally {$output.Dispose()}
}
foreach ($bad in @(
    '',$request.Replace('GET','POST'),$request.Replace('GET','get'),$request.Replace('HTTP/1.1','HTTP/1.0'),
    $request.Replace($token,'wrong'),$request.Replace($token,$token+'?ignored'),$request.Replace('127.0.0.1','localhost'),
    $request.Replace('45678','45679'),$request.Replace('127.0.0.1','127.0.0.1.invalid'),$request.Replace('Host:','Origin:'),
    $request.Replace('Host:',"Host: 127.0.0.1:$port`r`nHost:"),$request.Replace('User-Agent:',"User-Agent: Firefox/1`r`nUser-Agent:"),
    $request.Replace('User-Agent:',"Transfer-Encoding: chunked`r`nUser-Agent:"),$request.Replace('User-Agent:',"Content-Length: 9`r`nUser-Agent:"),
    $request.Replace('PRIVATE_AGENT','X'*8200),$request.TrimEnd(),$request.Replace("`r`n","`n"),($request+'body')
)) {Assert-Handoff (-not (Test-HandoffRequest $bad)) 'invalid request rejected'}
Assert-Handoff (-not (Test-HandoffRequest $request 0)) 'exhausted time budget'
Assert-Handoff ((Test-HandoffRequest $request.Replace('Host:','host:')) -eq '其他') 'valid lowercase header'
