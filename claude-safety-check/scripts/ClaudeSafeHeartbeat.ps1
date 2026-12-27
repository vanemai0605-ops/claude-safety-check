#Requires -Version 5.1
# Dot-sourcing is offline. The caller loads FirefoxGuard.ps1, verifies the
# dedicated browser and obtains its DigiLink port and listener PID first.
. (Join-Path $PSScriptRoot 'PublicEgress.ps1')

# Keep the two I/O factories separate so the offline tests can substitute both.
function New-ClaudeHeartbeatClient {
    return [Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
}

function New-ClaudeHeartbeatTls($Stream) {
    # The platform validates both the certificate chain and the host name.
    return [Net.Security.SslStream]::new($Stream,$false)
}

function Wait-ClaudeHeartbeatTask($Task,$Clock,[int]$TimeoutMs) {
    $remaining=$TimeoutMs-$Clock.ElapsedMilliseconds
    if($remaining -le 0 -or -not $Task.Wait([int]$remaining)){
        throw [TimeoutException]::new()
    }
}

function Get-ClaudeHeartbeatStatusCode($Stream,[string]$Request,$Clock,[int]$TimeoutMs) {
    $bytes=[Text.Encoding]::ASCII.GetBytes($Request)
    Wait-ClaudeHeartbeatTask ($Stream.WriteAsync($bytes,0,$bytes.Length)) $Clock $TimeoutMs
    $buffer=New-Object byte[] 16384
    $used=0
    while($used -lt $buffer.Length){
        $read=$Stream.ReadAsync($buffer,$used,($buffer.Length-$used))
        Wait-ClaudeHeartbeatTask $read $Clock $TimeoutMs
        if($read.Result -le 0){throw [IO.EndOfStreamException]::new()}
        $used+=$read.Result
        $headers=[Text.Encoding]::ASCII.GetString($buffer,0,$used)
        if($headers.Contains("`r`n`r`n")){
            if($headers -cmatch '\AHTTP/1\.[01] ([1-5][0-9]{2})(?: [^\r\n]*)?\r\n'){
                return [int]$Matches[1]
            }
            return 0
        }
    }
    return 0
}

function Invoke-ClaudeHeartbeatRequest([int]$Port,[int]$TimeoutMs) {
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $client=$null
    $tls=$null
    try{
        # Only this numeric loopback socket is opened. CONNECT passes the
        # destination name to the proxy without a local lookup or direct retry.
        $client=New-ClaudeHeartbeatClient
        Wait-ClaudeHeartbeatTask ($client.ConnectAsync([ipaddress]::Loopback,$Port)) $clock $TimeoutMs
        $stream=$client.GetStream()
        $name='www.cloudflare.com'
        $connect="CONNECT ${name}:443 HTTP/1.1`r`nHost: ${name}:443`r`n`r`n"
        $code=Get-ClaudeHeartbeatStatusCode $stream $connect $clock $TimeoutMs
        if($code -in 502,503,504){return 'failed'}
        if($code -ne 200){return 'unknown'}

        $tls=New-ClaudeHeartbeatTls $stream
        Wait-ClaudeHeartbeatTask ($tls.AuthenticateAsClientAsync($name)) $clock $TimeoutMs
        if(-not $tls.IsAuthenticated -or -not $tls.IsEncrypted){return 'unknown'}
        # HEAD only: no trace body, identity, credentials, cookies or redirects.
        $head="HEAD /cdn-cgi/trace HTTP/1.1`r`nHost: $name`r`nCache-Control: no-store`r`nConnection: close`r`n`r`n"
        $code=Get-ClaudeHeartbeatStatusCode $tls $head $clock $TimeoutMs
        # Even a refusal or service error from the authenticated destination
        # demonstrates that this HTTPS path responded.
        if($code -ge 200 -and $code -le 599){return 'reachable'}
        return 'unknown'
    }catch{
        $errorType=$_.Exception
        $result='unknown'
        while($errorType){
            if($errorType -is [Security.Authentication.AuthenticationException]){return 'unknown'}
            if($errorType -is [TimeoutException] -or $errorType -is [Net.Sockets.SocketException] -or
               $errorType -is [IO.IOException]){$result='failed'}
            $errorType=$errorType.InnerException
        }
        return $result
    }finally{
        # Closing the socket cancels any read/handshake still in progress.
        if($client){$client.Close()}
        if($tls){$tls.Dispose()}
    }
}

# With an already validated process identity, the caller loads ClaudeSafeListener.ps1.
# Never fall back to a PID-only check if the bound process identity is unavailable.
function Test-ClaudeHeartbeatRoute {
    param([int]$Port,[int]$OwnerId,[datetime]$StartTimeUtc)
    if($PSBoundParameters.ContainsKey('StartTimeUtc')){
        $state=Test-ClaudeSafeListener -Port $Port -OwnerId $OwnerId -StartTimeUtc $StartTimeUtc
        return $state -is [string] -and $state -ceq 'ready'
    }
    $listener=Test-ClaudeEgressListener -Port $Port -OwnerId $OwnerId
    return $listener -is [bool] -and $listener
}

function Invoke-ClaudeSafeHeartbeat {
    param([int]$Port,[int]$OwnerId,[int]$TimeoutMs=3000,[datetime]$StartTimeUtc)
    $ErrorActionPreference='Stop'
    if($Port -lt 1 -or $Port -gt 65535 -or $OwnerId -lt 1 -or
       $TimeoutMs -lt 100 -or $TimeoutMs -gt 10000){return 'unknown'}
    try{
        $route=@{Port=$Port;OwnerId=$OwnerId}
        if($PSBoundParameters.ContainsKey('StartTimeUtc')){$route.StartTimeUtc=$StartTimeUtc}
        if(-not (Test-ClaudeHeartbeatRoute @route)){return 'unknown'}
        $result=Invoke-ClaudeHeartbeatRequest -Port $Port -TimeoutMs $TimeoutMs
        if(-not (Test-ClaudeHeartbeatRoute @route)){return 'unknown'}
        if($result -is [string] -and $result -cin 'reachable','failed'){return $result}
    }catch{}
    return 'unknown'
}
