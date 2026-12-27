#Requires -Version 5.1
# No sockets or listener inspections. Drive the actual CONNECT and HEAD code
# with two independent in-memory streams and a mock listener.
$ErrorActionPreference='Stop'
. (Join-Path (Split-Path $PSScriptRoot -Parent) 'claude-safety-check\scripts\ClaudeSafeHeartbeat.ps1')

function Assert-HeartbeatCase([bool]$Ok,[string]$Case){
    if(-not $Ok){throw "FAIL $Case"}
    "PASS $Case"
}

function New-HeartbeatTask([int]$Count=0,$ErrorToRaise=$null){
    $source=[Threading.Tasks.TaskCompletionSource[int]]::new()
    if($ErrorToRaise){$source.SetException([Exception]$ErrorToRaise)}else{$source.SetResult($Count)}
    return $source.Task
}

function New-HeartbeatFixtureStream([string]$Reply){
    $stream=[pscustomobject]@{
        Reply=$Reply;Written='';Position=0;Chunk=10;LongWait=$false
        IsEncrypted=$true;IsAuthenticated=$true;Disposed=$false;Server='';AuthError=$null
    }
    $stream | Add-Member ScriptMethod WriteAsync {
        param($Data,$Offset,$Count)
        $this.Written+=[Text.Encoding]::ASCII.GetString($Data,$Offset,$Count)
        return New-HeartbeatTask
    }
    $stream | Add-Member ScriptMethod ReadAsync {
        param($Data,$Offset,$Count)
        if($this.LongWait){return [Threading.Tasks.TaskCompletionSource[int]]::new().Task}
        $remaining=$this.Reply.Length-$this.Position
        $n=[Math]::Min($Count,[Math]::Min($this.Chunk,$remaining))
        $null=[Text.Encoding]::ASCII.GetBytes($this.Reply,$this.Position,$n,$Data,$Offset)
        $this.Position+=$n
        return New-HeartbeatTask $n
    }
    $stream | Add-Member ScriptMethod AuthenticateAsClientAsync {
        param($ServerName)
        $this.Server=$ServerName
        return New-HeartbeatTask -ErrorToRaise $this.AuthError
    }
    $stream | Add-Member ScriptMethod Dispose {$this.Disposed=$true}
    return $stream
}

function Reset-HeartbeatFixture {
    $script:beat=[pscustomobject]@{
        checks=0;rejectAt=0;connections=0;closed=$false;dialError=$null
        boundChecks=0;boundResult='lost';start=[datetime]::UtcNow.AddSeconds(-10)
        proxy=(New-HeartbeatFixtureStream "HTTP/1.1 200 Connection established`r`n`r`n")
        tls=(New-HeartbeatFixtureStream "HTTP/1.1 200 OK`r`nX-Fixture: DO-NOT-EXPORT`r`n`r`n")
    }
}

function Test-ClaudeEgressListener([int]$Port,[int]$OwnerId){
    $script:beat.checks++
    return $script:beat.rejectAt -ne $script:beat.checks -and $Port -eq 7892 -and $OwnerId -eq 101
}

function Test-ClaudeSafeListener([int]$Port,[int]$OwnerId,[datetime]$StartTimeUtc){
    $script:beat.boundChecks++
    if($script:beat.boundChecks -eq $script:beat.rejectAt){return $script:beat.boundResult}
    if($Port -ne 7892 -or $OwnerId -ne 101 -or $StartTimeUtc -ne $script:beat.start -or $StartTimeUtc.Kind -ne 'Utc'){
        return 'lost'
    }
    return 'ready'
}

function New-ClaudeHeartbeatClient {
    $client=[pscustomobject]@{}
    $client | Add-Member ScriptMethod ConnectAsync {
        param($Address,$Port)
        if($Address -isnot [ipaddress] -or -not $Address.Equals([ipaddress]::Loopback) -or $Port -ne 7892){
            throw 'Incorrect proxy destination'
        }
        $script:beat.connections++
        return New-HeartbeatTask -ErrorToRaise $script:beat.dialError
    }
    $client | Add-Member ScriptMethod GetStream {return $script:beat.proxy}
    $client | Add-Member ScriptMethod Close {$script:beat.closed=$true}
    return $client
}

function New-ClaudeHeartbeatTls($Stream){
    if(-not [object]::ReferenceEquals($Stream,$script:beat.proxy)){throw 'TLS not on CONNECT socket'}
    return $script:beat.tls
}

function Assert-HeartbeatReply([string]$Expected,[string]$Name,[int]$Timeout=3000){
    $seen=@(Invoke-ClaudeSafeHeartbeat -Port 7892 -OwnerId 101 -TimeoutMs $Timeout)
    Assert-HeartbeatCase ($seen.Count -eq 1 -and $seen[0] -ceq $Expected -and
        $script:beat.connections -eq 1 -and $script:beat.closed -and $script:beat.checks -eq 2) $Name
}

Reset-HeartbeatFixture
foreach($inputRow in @(@(0,101,3000),@(65536,101,3000),@(7892,0,3000),@(7892,101,0),@(7892,101,10001))){
    $value=Invoke-ClaudeSafeHeartbeat -Port $inputRow[0] -OwnerId $inputRow[1] -TimeoutMs $inputRow[2]
    Assert-HeartbeatCase ($value -ceq 'unknown' -and -not $script:beat.checks -and -not $script:beat.connections) 'invalid arguments stay offline'
}
$script:beat.rejectAt=1
$value=Invoke-ClaudeSafeHeartbeat -Port 7892 -OwnerId 101
Assert-HeartbeatCase ($value -ceq 'unknown' -and $script:beat.checks -eq 1 -and -not $script:beat.connections) 'unverified listener stays offline'
Reset-HeartbeatFixture
$script:beat.rejectAt=2
Assert-HeartbeatReply 'unknown' 'listener replacement invalidates a response'
Assert-HeartbeatCase (-not $script:beat.boundChecks) 'no identity supplied uses original listener check'

foreach($state in 'lost','unknown','READY',$true){
    foreach($at in 1,2){
        Reset-HeartbeatFixture
        $script:beat.rejectAt=$at
        $script:beat.boundResult=$state
        $value=Invoke-ClaudeSafeHeartbeat -Port 7892 -OwnerId 101 -StartTimeUtc $script:beat.start
        Assert-HeartbeatCase ($value -ceq 'unknown' -and -not $script:beat.checks -and
            $script:beat.boundChecks -eq $at -and $script:beat.connections -eq ($at-1)) "bound check $at rejects $state without fallback"
    }
}
foreach($expected in 'reachable','failed'){
    Reset-HeartbeatFixture
    if($expected -eq 'failed'){$script:beat.dialError=[Net.Sockets.SocketException]::new(10061)}
    $value=Invoke-ClaudeSafeHeartbeat -Port 7892 -OwnerId 101 -StartTimeUtc $script:beat.start
    Assert-HeartbeatCase ($value -ceq $expected -and $script:beat.boundChecks -eq 2 -and -not $script:beat.checks -and
        $script:beat.connections -eq 1 -and $script:beat.closed) "bound listener verified twice with result $expected"
}

Reset-HeartbeatFixture
Assert-HeartbeatReply 'reachable' 'single sanitized result on fragmented responses'
Assert-HeartbeatCase ($script:beat.proxy.Written -ceq "CONNECT www.cloudflare.com:443 HTTP/1.1`r`nHost: www.cloudflare.com:443`r`n`r`n" -and
    $script:beat.tls.Server -ceq 'www.cloudflare.com' -and $script:beat.tls.Disposed -and
    $script:beat.tls.Written -ceq "HEAD /cdn-cgi/trace HTTP/1.1`r`nHost: www.cloudflare.com`r`nCache-Control: no-store`r`nConnection: close`r`n`r`n") 'fixed anonymous request only on authenticated connection'

foreach($code in 302,403,429,502,503){
    Reset-HeartbeatFixture
    $script:beat.tls.Reply="HTTP/1.1 $code response`r`nLocation: https://example.invalid`r`n`r`n"
    Assert-HeartbeatReply 'reachable' "authenticated server answered $code without a redirect or retry"
}
foreach($code in 302,407,502,503,504){
    Reset-HeartbeatFixture
    $script:beat.proxy.Reply="HTTP/1.0 $code status`r`n`r`n"
    $expected=if($code -ge 500){'failed'}else{'unknown'}
    Assert-HeartbeatReply $expected "CONNECT returned $code"
    Assert-HeartbeatCase (-not $script:beat.tls.Server -and -not $script:beat.tls.Written) 'no TLS on rejected CONNECT'
}
foreach($field in 'IsEncrypted','IsAuthenticated'){
    Reset-HeartbeatFixture
    $script:beat.tls.$field=$false
    Assert-HeartbeatReply 'unknown' "TLS $field absent"
    Assert-HeartbeatCase (-not $script:beat.tls.Written) 'no cleartext fallback'
}
Reset-HeartbeatFixture
$script:beat.tls.AuthError=[Security.Authentication.AuthenticationException]::new('DO-NOT-EXPORT')
Assert-HeartbeatReply 'unknown' 'certificate error is inconclusive'
Reset-HeartbeatFixture
$script:beat.dialError=[Net.Sockets.SocketException]::new(10061)
Assert-HeartbeatReply 'failed' 'proxy socket refused'
Reset-HeartbeatFixture
$script:beat.tls.Reply=''
Assert-HeartbeatReply 'failed' 'transport closed without response'
Reset-HeartbeatFixture
$script:beat.tls.Reply="invalid HTTP/1.1 200 OK`r`n`r`n"
Assert-HeartbeatReply 'unknown' 'malformed response is inconclusive'
Reset-HeartbeatFixture
$script:beat.proxy.Reply="HTTP/1.1 200 OK`r`nX: "+('x'*16384)+"`r`n`r`n"
$script:beat.proxy.Chunk=16384
Assert-HeartbeatReply 'unknown' 'oversized proxy headers rejected'
Reset-HeartbeatFixture
$script:beat.tls.LongWait=$true
$watch=[Diagnostics.Stopwatch]::StartNew()
Assert-HeartbeatReply 'failed' 'bounded response timeout' 150
Assert-HeartbeatCase ($watch.ElapsedMilliseconds -lt 1800 -and $script:beat.tls.Disposed) 'timed-out resources released'
