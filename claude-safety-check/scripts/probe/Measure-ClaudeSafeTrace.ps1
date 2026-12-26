#Requires -Version 5.1
#Requires -RunAsAdministrator
# One temporary trace, system-wide while collecting. Only counts for selected
# names / PIDs leave the parser. Absence of a matching event is not proof.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RunDir,
    [ValidateRange(5,100)][int]$Seconds=100
)
$ErrorActionPreference='Stop'
$folder=Get-Item -LiteralPath $RunDir -Force
if (-not $folder.PSIsContainer -or $folder.FullName -notmatch '^[A-Za-z]:\\' -or
    $folder.Attributes -band [IO.FileAttributes]::ReparsePoint -or
    [IO.DriveInfo]::new($folder.Root.FullName).DriveType -ne 'Fixed') { throw 'Local directory required.' }
if ($folder.Name -cnotmatch '^ClaudeSafeProbe-[a-f0-9]{32}$' -or
    $folder.Parent.FullName -ne [IO.Path]::GetTempPath().TrimEnd('\') -or
    $folder.Parent.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Invalid run directory.'}
$ready=Join-Path $folder.FullName 'trace.ready'
$done=Join-Path $folder.FullName 'trace.done'
$output=Join-Path $folder.FullName 'trace-result.json'
foreach($path in $ready,$done,$output) {
    if(Test-Path -LiteralPath $path){throw 'Use a fresh run directory.'}
}
$session='ClaudeSafeDns-'+[guid]::NewGuid().ToString('N')
# Keep raw system events inside an administrator-only directory.
$private=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) $session
$acl=[Security.AccessControl.DirectorySecurity]::new()
$acl.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')
if([IO.Directory]::Exists($private)){throw 'Directory already exists.'}
$null=[IO.Directory]::CreateDirectory($private,$acl)
$etl=Join-Path $private 'events.etl'
$providers=Join-Path $private 'providers.txt'
$logman=Join-Path ([Environment]::SystemDirectory) 'logman.exe'
$dns='Microsoft-Windows-DNS-Client'
$net='Microsoft-Windows-Kernel-Network'
$stats=[ordered]@{
    startCode=0; status='starting'; stopped=$false; cleaned=$false; timeout=$false; nearLimit=$false
    dnsEvents=0; namedDnsEvents=0; networkEvents=0; decodeErrors=0; names=@(); processes=@()
}
$started=$false
$procMap=@{}
$nameMap=@{}
$operations=@{10='tcpSend';11='tcpReceive';12='tcpConnect';26='tcpSend';27='tcpReceive';28='tcpConnect'
              42='udpSend';43='udpReceive';58='udpSend';59='udpReceive'}
function Read-TraceEvent($record) {
    $kind=$record.ProviderName
    $id=[int]$record.Id
    if ($kind -eq $dns) {
        $stats.dnsEvents++
        $xml=[xml]$record.ToXml()
        foreach($node in $xml.Event.EventData.Data) {
            if($node.Name -notin 'QueryName','Name','HostName','DnsName') {continue}
            $stats.namedDnsEvents++
            $key=$node.InnerText.TrimEnd('.')
            if($nameMap.ContainsKey($key)) {
                $match=$nameMap[$key]
                $match.events++
                if($id -notin $match.ids){$match.ids+=$id}
                if($procMap.ContainsKey([int]$record.ProcessId)) {$match.targetEvents++}
            }
            break
        }
        return
    }
    if($kind -ne $net -or -not $operations.ContainsKey($id)){return}
    $stats.networkEvents++
    # For these Kernel-Network IDs the payload PID is authoritative, not
    # the system thread that produced the ETW event. Skip unrelated traffic.
    $fields=$record.Properties
    $owner=[int]$fields[0].Value
    if(-not $procMap.ContainsKey($owner)){return}
    $p=$procMap[$owner]
    $xml=[xml]$record.ToXml()
    $map=@{}
    foreach($node in $xml.Event.EventData.Data){$map[$node.Name]=$node.InnerText}
    if([int]$map.PID -ne $owner){$p.unknown++;return}
    $operation=$operations[$id]
    $ipText=$map.daddr
    $port=$map.dport
    if ($operation -like '*Receive') {$ipText=$map.saddr; $port=$map.sport}
    if(-not $ipText -or -not $port){$p.unknown++;return}
    if($ipText -match '^\d+$'){$ip=[ipaddress]::new([BitConverter]::GetBytes([uint32]$ipText))}
    elseif ($ipText -match '^[0-9a-fA-F]{32}$') {
        $ip=[ipaddress]::new([byte[]]@(for($i=0;$i -lt 32;$i+=2){[Convert]::ToByte($ipText.Substring($i,2),16)}))
    } else {$ip=[ipaddress]::Parse($ipText)}
    if ($ip.IsIPv4MappedToIPv6){$ip=$ip.MapToIPv4()}
    if([ipaddress]::IsLoopback($ip)){$p.loopback++;return}
    $p[$operation]++
    if ([int]$port -eq 53){$p.port53++}
    if ([int]$port -eq 13568){$p.port53ByteSwapped++}
}
try {
    try {
        @("$dns 0xffffffffffffffff 5","$net 0xffffffffffffffff 5") | Out-File -LiteralPath $providers -NoClobber -Encoding ascii
        # Direct ETW sessions cannot use the scheduled duration switch.
        # Stop on trace.done or the bounded stopwatch below, including on exceptions.
        $null=& $logman create trace $session -o $etl -f bin -max 32 -pf $providers -ets
        $stats.startCode=$LASTEXITCODE
        if($stats.startCode -ne 0){throw 'Start failed'}
        $started=$true
        $stats.status='capturing'
        $clock=[Diagnostics.Stopwatch]::StartNew()
        'ready' | Out-File -LiteralPath $ready -NoClobber -Encoding ascii
        while (-not [IO.File]::Exists($done) -and $clock.Elapsed.TotalSeconds -lt $Seconds) {
            Start-Sleep -Milliseconds 100
        }
        $stats.timeout=-not [IO.File]::Exists($done)
    } finally {
        if($started){
            foreach($attempt in 1,2){
                & $logman stop $session -ets | Out-Null
                if($LASTEXITCODE -eq 0){$stats.stopped=$true;break}
                Start-Sleep -Milliseconds 200
            }
        }
    }
    if(-not $stats.stopped){throw 'Stop failed'}
    $stats.status='scope'
    $spec=Get-Item -LiteralPath (Join-Path $folder.FullName 'scope.json') -Force
    if ($spec.Length -gt 8192 -or ($spec.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'Invalid scope.'}
    $scope=Get-Content -LiteralPath $spec.FullName -Encoding UTF8 -Raw | ConvertFrom-Json
    if (@($scope.names).Count -ne 6 -or @($scope.pids).Count -gt 256 -or
        $scope.names[0] -cnotmatch '^cache-([a-f0-9]{20})\.example\.com$'){throw 'Invalid scope.'}
    $tag=$Matches[1]
    $expected=@("cache-$tag.example.com","down-$tag.example.org","fail-$tag.example.org","www.example.org","www.example.com","example.com")
    foreach($i in 0..5){if($scope.names[$i] -isnot [string] -or $scope.names[$i] -cne $expected[$i]){throw 'Invalid name.'}}
    foreach($query in $scope.names){
        $key=([string]$query).TrimEnd('.')
        if(-not $key -or $nameMap.ContainsKey($key)){throw 'Unique names required'}
        $entry=[ordered]@{index=$stats.names.Count;events=0;targetEvents=0;ids=@()}
        $nameMap[$key]=$entry
        $stats.names+=$entry
    }
    foreach($number in $scope.pids) {
        $owner=[int]$number
        if($owner -le 0 -or $procMap.ContainsKey($owner)){continue}
        $entry=[ordered]@{pid=$owner;loopback=0;tcpConnect=0;tcpSend=0;tcpReceive=0;udpSend=0;udpReceive=0;port53=0;port53ByteSwapped=0;unknown=0}
        $procMap[$owner]=$entry
        $stats.processes+=$entry
    }
    $stats.status='decoding'
    $stats.nearLimit=(Get-Item -LiteralPath $etl).Length -ge 31MB
    Get-WinEvent -Path $etl -Oldest -ErrorAction Stop | ForEach-Object {
        $record=$_
        try { Read-TraceEvent $record } catch {$stats.decodeErrors++} finally {$record.Dispose()}
    }
    $stats.status='complete'
} catch {
    $stats.status+='-failed'
    $stats.failureType=$_.Exception.GetType().Name
} finally {
    if ([IO.File]::Exists($providers)) {Remove-Item -LiteralPath $providers -Force -ErrorAction SilentlyContinue}
    if ([IO.File]::Exists($etl)) {
        try {Remove-Item -LiteralPath $etl -Force -ErrorAction Stop} catch {}
    }
    try {[IO.Directory]::Delete($private,$false)}catch{}
    $stats.cleaned=-not [IO.Directory]::Exists($private)
    $stats | ConvertTo-Json -Depth 6 -Compress | Out-File -LiteralPath $output -Encoding ascii -NoClobber
    if(-not $stats.cleaned -or ($started -and -not $stats.stopped)){exit 2}
}
