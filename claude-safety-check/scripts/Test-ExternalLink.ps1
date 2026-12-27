#Requires -Version 5.1
# User-initiated browser handoff. No URL argument, persistent state or diagnostics.
[CmdletBinding(PositionalBinding=$false)]
param([switch]$SelfTest)
$ErrorActionPreference='Stop'

function Read-ClaudeHandoffRequest([IO.Stream]$Stream,[int]$Port,[string]$Token,[int]$TimeoutMs) {
    # Accept one bounded, bodyless HTTP/1.1 request. Only the browser family
    # reaches the rendering layer. Discard unexpected or partial requests.
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $buffer=[byte[]]::new(8192)
    $length=0
    while ($length -lt $buffer.Length) {
        $remaining=$TimeoutMs-$clock.ElapsedMilliseconds
        if ($remaining -le 0) {return}
        if ($Stream.CanTimeout) {$Stream.ReadTimeout=[int]$remaining}
        $read=$Stream.Read($buffer,$length,$buffer.Length-$length)
        if ($read -le 0) {return}
        $length+=$read
        $text=[Text.Encoding]::ASCII.GetString($buffer,0,$length)
        if ($text.Contains("`r`n`r`n")) {break}
        if ($length -gt 0 -and $buffer[0] -ne 71) {return}
    }
    if (-not $text.EndsWith("`r`n`r`n") -or $text -match '[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]') {return}
    $lines=$text.Substring(0,$text.Length-4).Split([string[]]@("`r`n"),[StringSplitOptions]::None)
    if ($lines[0] -cne "GET /$Token HTTP/1.1") {return}
    $hasHost=$false; $hasAgent=$false; $family='其他'
    for ($i=1;$i -lt $lines.Count;$i++) {
        if ($lines[$i] -notmatch '\A([A-Za-z0-9-]+):[ \t]*([^\r\n]*)\z') {return}
        $key=$Matches[1];$value=$Matches[2].Trim(" `t".ToCharArray())
        if ($key -eq 'Host') {
            if ($hasHost -or $value -cne "127.0.0.1:$Port") {return}
            $hasHost=$true
        } elseif ($key -eq 'User-Agent') {
            if ($hasAgent) {return}
            $hasAgent=$true
            if ($value -match '\b(?:Edg|Edge|EdgiOS|EdgA)/\d') {$family='Edge'}
            elseif ($value -match '\b(?:Firefox|FxiOS)/\d') {$family='Firefox'}
            elseif ($value -match '\b(?:Chrome|CriOS)/\d' -and $value -notmatch '\b(?:OPR|Vivaldi|YaBrowser)/') {$family='Chrome'}
        } elseif ($key -eq 'Transfer-Encoding' -or ($key -eq 'Content-Length' -and $value -cne '0')) {return}
    }
    if ($hasHost) {return $family}
}

function Send-ClaudeHandoffPage([IO.Stream]$Stream,[ValidateSet('Firefox','Chrome','Edge','其他')][string]$Family) {
    $heading="检测到 $Family 浏览器"
    if ($Family -eq 'Firefox') {
        $heading='检测到 Firefox，请核对配置'
        $advice='在<strong>当前窗口</strong>按 Ctrl + T 新建标签页，输入 <code>about:support</code> 并回车。找到「配置文件夹」，核对目录末尾是否为 <code>ClaudeSafe</code>。如果使用自定义目录，请与专用入口核对。未确认前请勿登录。'
    } else {
        if ($Family -eq '其他') {$heading='检测到其他浏览器'}
        $advice='请不要在这个窗口继续登录。关闭测试页，从桌面「Claude 安心使用」打开专用 Firefox，再核对需要访问的页面。'
    }
    $html=@"
<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>外部链接核对 · ClaudeSafe</title>
<style>body{background:#111923;color:#e9f2ff;font:17px/1.8 system-ui,"Microsoft YaHei",sans-serif;margin:0}main{max-width:35em;margin:10vh auto;padding:1.6em}h1{font-size:1.6em;line-height:1.4}header,code{color:#92dcff}footer{color:#b6c4d3;font-size:.9em;border-top:1px solid #35475c;padding-top:1em}</style>
<main><header>ClaudeSafe · 本机外链测试</header><h1>$heading</h1><p>$advice</p>
<footer>仅测试 Windows 打开普通 HTTP 链接的方式。浏览器类型根据本次请求推测，无法自动确认配置目录，也不能代替邮箱或 HTTPS 链接实测。需要复测时请重新点按安心灯里的测试按钮。</footer></main></html>
"@
    $body=[Text.Encoding]::UTF8.GetBytes($html)
    $headers=@(
        'HTTP/1.1 200 OK'
        'Content-Type: text/html; charset=utf-8'
        "Content-Length: $($body.Length)"
        "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        'Cache-Control: no-store'
        'Referrer-Policy: no-referrer'
        'X-Content-Type-Options: nosniff'
        'X-Frame-Options: DENY'
        'Connection: close'
        ''
        ''
    ) -join "`r`n"
    $head=[Text.Encoding]::ASCII.GetBytes($headers)
    $Stream.Write($head,0,$head.Length)
    $Stream.Write($body,0,$body.Length)
    $Stream.Flush()
}

function Invoke-ClaudeHandoff {
    $listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    try {
        $listener.ExclusiveAddressUse=$true
        $listener.Start(4)
        $port=$listener.LocalEndpoint.Port
        $token=[guid]::NewGuid().ToString('N')
        $launch=[Diagnostics.ProcessStartInfo]::new()
        $launch.UseShellExecute=$true
        $launch.FileName="http://127.0.0.1:$port/$token"
        $app=[Diagnostics.Process]::Start($launch)
        if ($null -ne $app) {$app.Dispose()}
        $clock=[Diagnostics.Stopwatch]::StartNew()
        while ($clock.ElapsedMilliseconds -lt 20000) {
            if (-not $listener.Pending()) {Start-Sleep -Milliseconds 40;continue}
            $client=$listener.AcceptTcpClient()
            try {
                $stream=$client.GetStream()
                $timeout=[Math]::Min(1800,[int](20000-$clock.ElapsedMilliseconds))
                $family=Read-ClaudeHandoffRequest $stream $port $token $timeout
                if (-not $family) {continue}
                $listener.Stop()
                $stream.WriteTimeout=1500
                Send-ClaudeHandoffPage $stream $family
                return $true
            } catch [IO.IOException] {
                if (-not $listener.Server.IsBound) {return $false}
            } finally {$client.Dispose()}
        }
        return $false
    } finally {$listener.Stop()}
}

if ($SelfTest) {
    $sample="GET /test HTTP/1.1`r`nHost: 127.0.0.1:43210`r`nUser-Agent: Firefox/1`r`n`r`n"
    $stream=[IO.MemoryStream]::new([Text.Encoding]::ASCII.GetBytes($sample))
    try {
        if ((Read-ClaudeHandoffRequest $stream 43210 test 1000) -ne 'Firefox') {throw 'Self-test failed'}
    } finally {$stream.Dispose()}
    'PASS external link in-memory request'
    return
}

try {if (Invoke-ClaudeHandoff) {return}} catch {}
try {
    $shell=New-Object -ComObject WScript.Shell
    [void]$shell.Popup('未能在规定时间内显示本机测试页。请核对 Windows 默认浏览器后重试。尚未确认链接落点，请勿继续登录。',10,'ClaudeSafe · 外链测试',48)
} catch {}
