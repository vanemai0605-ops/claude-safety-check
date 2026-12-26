#Requires -Version 5.1
# Read-only. No network probes, audit-policy changes, firewall writes or disconnects.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$AppId,
    [ValidateRange(1,10080)][int]$SinceMinutes = 60,
    [ValidateRange(1,65535)][int]$ProxyPort,
    [string[]]$ExecutablePaths = @(),
    [switch]$RulesAndEventsOnly,
    [switch]$Json
)
$ErrorActionPreference = 'Stop'

function Get-AuditDevicePath([string]$Drive) {
    # WFP often logs an NT device path. Never match a suffix or assume C: is Volume1.
    if (-not ('ClaudeSafety.NativePaths' -as [type])) {
        Add-Type -Namespace ClaudeSafety -Name NativePaths -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet=System.Runtime.InteropServices.CharSet.Unicode)]
public static extern uint QueryDosDevice(string name, System.Text.StringBuilder buffer, uint size);
'@
    }
    $buffer = [Text.StringBuilder]::new(32768)
    if ([ClaudeSafety.NativePaths]::QueryDosDevice($Drive, $buffer, $buffer.Capacity)) {
        return $buffer.ToString().Split([char]0)[0]
    }
}

function Get-AuditIP([string]$Address) {
    $ip = $null
    if ([Net.IPAddress]::TryParse($Address,[ref]$ip)) {
        if ($ip.IsIPv4MappedToIPv6) { return $ip.MapToIPv4() }
        return $ip
    }
}

function Test-AuditAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { return ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
    finally { $identity.Dispose() }
}

function Get-AuditHostSummary {
    $admin=$null
    try { $admin = Test-AuditAdministrator } catch {}
    $adapters = $null
    try { $adapters = @(Get-NetAdapter -Physical -ErrorAction Stop | Select-Object Name,Status) } catch {}
    [pscustomobject]@{
        WindowsVersion=[Environment]::OSVersion.Version.ToString()
        WindowsBuild=[Environment]::OSVersion.Version.Build
        Administrator=$admin
        PhysicalAdapters=$adapters
    }
}

function Get-BlockEvidence($Rules, [int]$Minutes) {
    $stats = [ordered]@{
        ReadStatus='no-valid-rules'; Matched=0; Tcp443=0; Dns53=0; Udp=0
        IPv4=0; IPv6=0; MissingOrigin=0; DeviceMappingIncomplete=$false
        UnreadableEvents=0; Truncated=$false; ByRule=@{}
    }
    $ruleById = @{}
    $drives = @{}
    $programsByPath = @{}
    foreach ($rule in $Rules) {
        if ($rule.Valid -ne $true -or -not $rule.Name -or $rule.Program -notmatch '^[A-Za-z]:\\') { continue }
        $ruleById[$rule.Name] = $rule
        $path = [string]$rule.Program
        $programsByPath[$path] = $path
        $drive = $path.Substring(0,2)
        if (-not $drives.ContainsKey($drive)) {
            try { $drives[$drive] = Get-AuditDevicePath $drive }
            catch { $drives[$drive] = $null }
        }
        if ($drives[$drive]) { $programsByPath[$drives[$drive]+$path.Substring(2)] = $path }
        else { $stats.DeviceMappingIncomplete=$true }
    }
    if (-not $ruleById.Count) { return [pscustomobject]$stats }
    $query = @{LogName='Security'; ProviderName='Microsoft-Windows-Security-Auditing'; Id=5157; StartTime=(Get-Date).AddMinutes(-$Minutes)}
    try {
        $events = @(Get-WinEvent -FilterHashtable $query -MaxEvents 2049 -ErrorAction Stop)
        $stats.ReadStatus = if ($events.Count) { 'read' } else { 'no-events' }
        $stats.Truncated = $events.Count -gt 2048
    } catch {
        $stats.ReadStatus = if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { 'no-events' }
            elseif ($_.Exception -is [UnauthorizedAccessException] -or $_.CategoryInfo.Category -eq 'PermissionDenied' -or ($_.Exception.HResult -band 0xffff) -eq 5) { 'access-denied' }
            else { 'unavailable' }
        return [pscustomobject]$stats
    }
    foreach ($record in ($events | Select-Object -First 2048)) {
        try {
            $data = @{}
            foreach ($node in ([xml]$record.ToXml()).Event.EventData.Data) { $data[$node.Name] = $node.InnerText }
            if ($data.Direction -notin @('%%14593','Outbound')) { continue }
            $program = $programsByPath[[string]$data.Application]
            if (-not $program) { continue }
            $ip = Get-AuditIP $data.DestAddress
            if (-not $ip -or [Net.IPAddress]::IsLoopback($ip) -or $ip.Equals([Net.IPAddress]::Any) -or $ip.Equals([Net.IPAddress]::IPv6Any)) { continue }
            if (-not $data.FilterOrigin -or $data.FilterOrigin -eq '-') { $stats.MissingOrigin++; continue }
            $rule = $ruleById[$data.FilterOrigin]
            if (-not $rule -or $rule.Program -ne $program) { continue }
            $family = if ($ip.AddressFamily -eq 'InterNetwork') { 'IPv4' } else { 'IPv6' }
            if ($rule.Kind -notin @($family,'Interface')) { continue }
            $stats.Matched++
            $stats[$family]++
            $stats.ByRule[$rule.Name] = 1 + [int]$stats.ByRule[$rule.Name]
            if ($data.Protocol -eq '6' -and $data.DestPort -eq '443') { $stats.Tcp443++ }
            if ($data.Protocol -in @('6','17') -and $data.DestPort -eq '53') { $stats.Dns53++ }
            if ($data.Protocol -eq '17') { $stats.Udp++ }
        } catch { $stats.UnreadableEvents++ }
    }
    return [pscustomobject]$stats
}

function Get-ProcessSnapshot([string[]]$Programs, [int]$Port) {
    $snapshot = [ordered]@{
        ProcessStatus='no-target'; TargetPids=@(); Candidates=@(); RunningServices=@()
        OtherCopies=0; UnreadableCopies=0
        TcpStatus='not-read'; EstablishedRemote=0; EstablishedLoopback=0; ToProxyPort=0
        UdpStatus='not-read'; UdpEndpoints=0; ListenerPids=@(); ListenerProcesses=@(); ServiceStatus='not-read'
    }
    if (-not $Programs.Count) { return [pscustomobject]$snapshot }
    try {
        $processes = @(Get-CimInstance -ClassName Win32_Process -Property ProcessId,ParentProcessId,Name,ExecutablePath -ErrorAction Stop)
        $snapshot.ProcessStatus='read'
    } catch {
        $snapshot.ProcessStatus='unavailable'
        return [pscustomobject]$snapshot
    }
    $names = @($Programs | ForEach-Object { [IO.Path]::GetFileName($_) })
    foreach ($copy in @($processes | Where-Object {$_.Name -in $names})) {
        if (-not $copy.ExecutablePath) {$snapshot.UnreadableCopies++}
        elseif ($copy.ExecutablePath -notin $Programs) {$snapshot.OtherCopies++}
    }
    $targets = @($processes | Where-Object { $_.ExecutablePath -in $Programs })
    $snapshot.TargetPids = @($targets | ForEach-Object { $_.ProcessId })
    $relatedIds = @($snapshot.TargetPids)
    # Helpers are leads for review. Never automatically add them to protection.
    do {
        $new = @($processes | Where-Object {
            $_.ProcessId -notin $relatedIds -and ($_.ParentProcessId -in $relatedIds -or $_.Name -in $names)
        })
        foreach ($item in $new) {
            $relatedIds += $item.ProcessId
            $snapshot.Candidates += [pscustomobject]@{Name=$item.Name; Pid=$item.ProcessId; PathVisible=[bool]$item.ExecutablePath}
        }
    } while ($new.Count)
    try {
        $snapshot.RunningServices = @(Get-CimInstance -ClassName Win32_Service -Property Name,ProcessId -ErrorAction Stop |
            Where-Object { $_.ProcessId -in $relatedIds } | Select-Object Name,ProcessId)
        $snapshot.ServiceStatus='read'
    } catch { $snapshot.ServiceStatus='unavailable' }
    try {
        $tcp = @(Get-NetTCPConnection -ErrorAction Stop)
        foreach ($row in $tcp) {
            if ($row.State -eq 'Listen' -and $Port -and $row.LocalPort -eq $Port) {
                $local = Get-AuditIP $row.LocalAddress
                if ($local -and ([Net.IPAddress]::IsLoopback($local) -or $local.Equals([Net.IPAddress]::Any) -or $local.Equals([Net.IPAddress]::IPv6Any))) {
                    $snapshot.ListenerPids += $row.OwningProcess
                }
            }
            if ($row.State -ne 'Established' -or $row.OwningProcess -notin $snapshot.TargetPids) { continue }
            $remote = Get-AuditIP $row.RemoteAddress
            if (-not $remote) { continue }
            if ([Net.IPAddress]::IsLoopback($remote)) {
                $snapshot.EstablishedLoopback++
                if ($Port -and $row.RemotePort -eq $Port) { $snapshot.ToProxyPort++ }
            } else { $snapshot.EstablishedRemote++ }
        }
        $snapshot.ListenerPids = @($snapshot.ListenerPids | Select-Object -Unique)
        $snapshot.ListenerProcesses = @($processes | Where-Object { $_.ProcessId -in $snapshot.ListenerPids } | Select-Object Name,ProcessId)
        $snapshot.TcpStatus='read'
    } catch { $snapshot.TcpStatus='unavailable' }
    try {
        $snapshot.UdpEndpoints = @(Get-NetUDPEndpoint -ErrorAction Stop | Where-Object { $_.OwningProcess -in $snapshot.TargetPids }).Count
        $snapshot.UdpStatus='read'
    } catch { $snapshot.UdpStatus='unavailable' }
    return [pscustomobject]$snapshot
}

. (Join-Path $PSScriptRoot 'ProxyOnly.Common.ps1')
Assert-ProxyOnlyAppId -AppId $AppId
$coverage = Get-ProxyOnlyCoverage -AppId $AppId
$expected = @($ExecutablePaths | ForEach-Object {
    if ($_ -notmatch '^[A-Za-z]:\\.*\.exe$') { throw 'Expected an absolute path to a local executable.' }
    [IO.Path]::GetFullPath($_)
})
$programs = @(@($coverage.Programs) + $expected | Where-Object { $_ } | Sort-Object -Unique)
$missing = @($programs | Where-Object { -not (Test-Path -LiteralPath $_ -PathType Leaf -ErrorAction SilentlyContinue) })
$uncovered = @($expected | Where-Object { $_ -notin $coverage.Programs })
$configuration = $coverage.Status
if ($configuration -eq 'pass' -and ($missing.Count -or $uncovered.Count)) { $configuration='review' }
$snapshot=$null
$runtime='not-read'
if (-not $RulesAndEventsOnly) {
    $snapshot=Get-ProcessSnapshot $programs $ProxyPort
    $runtime=if ($snapshot.OtherCopies -or $configuration -eq 'review') {'review'}
        elseif ($snapshot.UnreadableCopies -or $snapshot.ProcessStatus -ne 'read' -or $configuration -ne 'pass') {'unknown'}
        elseif (-not $snapshot.TargetPids.Count) {'idle'}
        else {'pass'}
}
$result = [pscustomobject]@{
    AppId=$AppId; SinceMinutes=$SinceMinutes; Configuration=$configuration
    ProtectedPrograms=@($coverage.Programs)
    RuleNames=@($coverage.Rules | ForEach-Object {$_.Name} | Sort-Object -Unique)
    HostSummary=if(-not $RulesAndEventsOnly){Get-AuditHostSummary}else{$null}
    Reasons=@($coverage.Reasons); Programs=$programs; MissingOrUnreadable=$missing; Uncovered=$uncovered
    ProxyPort=if ($ProxyPort) { $ProxyPort } else { $null }
    Snapshot=$snapshot; RuntimeStatus=$runtime
    Blocks5157=Get-BlockEvidence $coverage.Rules $SinceMinutes
    Limitations=@(
        'Configuration covers named files only. Review helper candidates and service hosts separately.'
        'A listener, TCP snapshot or local UDP endpoint cannot establish direction, proxy routing or DNS behavior.'
        'Counts describe matching 5157 records only. No evidence is inconclusive. Port numbers do not prove traffic contents.'
        'No disconnect performed. Proxy DIRECT routes and other programs are outside this check.'
    )
}
if ($Json) { $result | ConvertTo-Json -Depth 7 -Compress } else { $result }
