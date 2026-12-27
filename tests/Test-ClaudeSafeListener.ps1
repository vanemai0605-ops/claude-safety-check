#Requires -Version 5.1
# The default tests use synthetic rows. -Loopback additionally checks the real
# Windows table against ephemeral, loopback-only sockets; no connection is made.
param([switch]$Loopback)
$ErrorActionPreference='Stop'
$scripts=Join-Path (Split-Path $PSScriptRoot -Parent) 'claude-safety-check\scripts'
. (Join-Path $scripts 'ClaudeSafeListener.ps1')
function Assert-ListenerCase([bool]$Success,[string]$Name) {
    if (-not $Success) {throw "Failed: $Name"}
    "PASS $Name"
}

Initialize-ClaudeSafeListener
$process=[Diagnostics.Process]::GetCurrentProcess()
try {$stamp=$process.StartTime.ToUniversalTime()} finally {$process.Dispose()}
if ($Loopback) {
    $v4=[Net.Sockets.TcpListener]::new([IPAddress]::Loopback,0)
    $v6=$null
    try {
        $v4.Start()
        $selected=$v4.LocalEndpoint.Port
        $got=@(Get-ClaudeSafeListenerRows -Port $selected | Where-Object LocalAddress -eq '127.0.0.1')
        Assert-ListenerCase ($got.Count -eq 1 -and $got[0].LocalPort -eq $selected -and
            $got[0].OwningProcess -eq $PID) 'Windows IPv4 table includes loopback port and owner'
        Assert-ListenerCase ((Test-ClaudeSafeListener $selected $PID $stamp) -ceq 'ready') 'Windows owner and timestamp match'
        if ([Net.Sockets.Socket]::OSSupportsIPv6) {
            $v6=[Net.Sockets.TcpListener]::new([IPAddress]::IPv6Loopback,0)
            $v6.Start()
            $sixPort=$v6.LocalEndpoint.Port
            $got=@(Get-ClaudeSafeListenerRows -Port $sixPort | Where-Object LocalAddress -eq '::1')
            Assert-ListenerCase ($got.Count -eq 1 -and $got[0].LocalPort -eq $sixPort -and
                $got[0].OwningProcess -eq $PID) 'Windows IPv6 table includes loopback port and owner'
        }
    } finally {
        $v4.Stop()
        if ($v6) {$v6.Stop()}
    }
    Assert-ListenerCase ((Test-ClaudeSafeListener $selected $PID $stamp) -ceq 'lost') 'test listener closed, test process still alive'
}

$one=[pscustomobject]@{LocalAddress='127.0.0.1';LocalPort=7892;OwningProcess=$PID}
$other=[pscustomobject]@{LocalAddress='127.0.0.1';LocalPort=7892;OwningProcess=$PID+1}
$six=[pscustomobject]@{LocalAddress='::1';LocalPort=7892;OwningProcess=$PID}
$mockRows=@($one)
$tableError=$false
function Get-ClaudeSafeListenerRows([int]$Port) {
    if ($tableError) {throw 'No readable listener table'}
    return $mockRows
}
function Assert-Observed([string]$Expected,[string]$Name) {
    $sample=@(Test-ClaudeSafeListener -Port 7892 -OwnerId $PID -StartTimeUtc $stamp)
    Assert-ListenerCase ($sample.Count -eq 1 -and $sample[0] -ceq $Expected) $Name
}
Assert-Observed 'ready' 'single pinned IPv4 owner'
Assert-ListenerCase ((Test-ClaudeSafeListener 7892 $PID ($stamp.AddTicks(1))) -ceq 'lost') 'PID reuse does not preserve identity'
Assert-ListenerCase ((Test-ClaudeSafeListener 0 $PID $stamp) -ceq 'unknown') 'invalid port'
Assert-ListenerCase ((Test-ClaudeSafeListener 7892 0 $stamp) -ceq 'unknown') 'invalid owner'
Assert-ListenerCase ((Test-ClaudeSafeListener 7892 $PID ($stamp.ToLocalTime())) -ceq 'unknown') 'UTC timestamp required'
$tableError=$true
Assert-Observed 'unknown' 'lookup failure is distinct from observed port loss'
$tableError=$false
$mockRows=@()
Assert-Observed 'lost' 'no listener'
$mockRows=@($other)
Assert-Observed 'lost' 'proxy replaced by another process'
$mockRows=@($one,$one)
Assert-Observed 'lost' 'duplicate IPv4 owner'
$mockRows=@($six)
Assert-Observed 'lost' 'IPv6 loopback cannot substitute for IPv4'
$mockRows=@($one,$six)
Assert-Observed 'ready' 'independent IPv6 loopback does not shadow IPv4'
foreach ($wildcard in '0.0.0.0','::','::ffff:0.0.0.0','::ffff:127.0.0.1') {
    $mockRows=@($one,[pscustomobject]@{LocalAddress=$wildcard;LocalPort=7892;OwningProcess=$PID})
    Assert-Observed 'lost' "ambiguous listener $wildcard"
}
