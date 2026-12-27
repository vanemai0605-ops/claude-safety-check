#Requires -Version 5.1
# No policy writes on import. Backup is called only from an approved change.
function Assert-ProxyOnlyAppId([string]$AppId) {
    if ($AppId -cnotmatch '\A[A-Za-z0-9][A-Za-z0-9_-]{0,47}\z') {
        throw 'Use 1-48 letters, digits, hyphens or underscores for AppId. Start with a letter or digit.'
    }
}

function Assert-ProxyOnlyAdministrator {
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'An administrator PowerShell session is required for -Apply.'
    }
}

function Enter-ProxyOnlyLock([string]$AppId) {
    Assert-ProxyOnlyAppId $AppId
    $mutex = [Threading.Mutex]::new($false,('Global\ClaudeSafety.ProxyOnly.'+$AppId.ToLowerInvariant()))
    try {
        if (-not $mutex.WaitOne(0)) { throw 'Another operation is working on this AppId.' }
    } catch [Threading.AbandonedMutexException] {
        $mutex.ReleaseMutex()
        $mutex.Dispose()
        throw 'Previous operation ended unexpectedly. Check the current rules before retrying.'
    } catch { $mutex.Dispose(); throw }
    return $mutex
}

function Backup-ProxyOnlyFirewall {
    $root = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'ClaudeSafety\FirewallBackups'
    $null = [IO.Directory]::CreateDirectory($root)
    $path = Join-Path $root ('policy-{0}-{1}.wfw' -f (Get-Date -Format 'yyyyMMdd-HHmmss'),[guid]::NewGuid().ToString('N'))
    $netsh = Join-Path ([Environment]::SystemDirectory) 'netsh.exe'
    & $netsh advfirewall export $path | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $path -PathType Leaf) -or
        (Get-Item -LiteralPath $path -ErrorAction Stop).Length -le 0) {
        throw 'Firewall policy export failed. No rule changes permitted.'
    }
    return $path
}

function Get-ProxyOnlyRanges([string]$Kind) {
    switch ($Kind) {
        'IPv4' { '0.0.0.1-126.255.255.255'; '128.0.0.0-255.255.255.255' }
        # :: is unspecified and cannot be a destination. ::1 is the loopback.
        'IPv6' { '::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff' }
        'Interface' { 'Any' }
        default { throw 'Unknown rule kind.' }
    }
}

function Resolve-ProxyOnlyProgram([string]$Path, [string]$PackageRoot='', [int]$Depth=0) {
    if ($Depth -gt 8) {throw 'Too many junctions in application path.'}
    if ($Path -notmatch '\A[A-Za-z]:\\[^:*?"/<>|\x00-\x1f]+\.exe\z' -or $Path.Contains('%') -or
        $Path -match '\\(\.{1,2}|[^\\]*[ .])\\') { throw 'Expected an absolute local .exe path without substitutions.' }
    $full = [IO.Path]::GetFullPath($Path)
    if ($PackageRoot -and -not $full.StartsWith($PackageRoot,[StringComparison]::OrdinalIgnoreCase)) {
        throw 'Executable path escaped the package.'
    }
    if ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($full)).DriveType -ne 'Fixed') {
        throw 'Executable must be on a local fixed drive.'
    }
    # A moved Win32 directory can appear as C:\... in the process list and as
    # a different volume in WFP. Include both paths in the reviewed plan.
    $current=$full.Substring(0,3)
    foreach ($segment in $full.Substring(3).Split('\')) {
        $current=[IO.Path]::Combine($current,$segment)
        $part=Get-Item -LiteralPath $current -Force -ErrorAction Stop
        if ($part.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            if ($PackageRoot -or $part.LinkType -ne 'Junction' -or @($part.Target).Count -ne 1) {
                throw 'Use a local executable without symbolic links or Appx redirects.'
            }
            $target=([string]@($part.Target)[0]).TrimEnd('\')+$full.Substring($current.Length)
            $resolved=@(Resolve-ProxyOnlyProgram -Path $target -Depth ($Depth+1))
            return @($full)+$resolved
        }
    }
    if ($part.PSIsContainer -or $part.Extension -ne '.exe') { throw 'Target must be an executable file.' }
    return $part.FullName
}

function New-ProxyOnlyPlan {
    param([string]$AppId, [string[]]$ExecutablePaths, [string]$AppxName,
          [string[]]$AppxRelativePaths, [string[]]$PhysicalInterfaceAliases)
    Assert-ProxyOnlyAppId $AppId
    $paths = @()
    if ($AppxName -or $AppxRelativePaths) {
        if ($ExecutablePaths -or -not $AppxRelativePaths -or $AppxName -notmatch '\A[A-Za-z0-9][A-Za-z0-9.-]{0,127}\z') {
            throw 'Specify one exact package name and its relative executable paths.'
        }
        $packages = @(Get-AppxPackage -Name $AppxName -ErrorAction Stop | Where-Object { $_.Name -eq $AppxName })
        if ($packages.Count -ne 1 -or -not $packages[0].InstallLocation) { throw 'Cannot identify one installed package for this user.' }
        $base = [IO.Path]::GetFullPath($packages[0].InstallLocation).TrimEnd('\') + '\'
        foreach ($relative in $AppxRelativePaths) {
            if (-not $relative -or [IO.Path]::IsPathRooted($relative) -or $relative -match '(^|[\\/])\.\.([\\/]|$)|:') {
                throw 'Appx paths must be relative and stay inside the package.'
            }
            $program = Resolve-ProxyOnlyProgram ($base+$relative.Replace('/','\')) -PackageRoot $base
            $paths += $program
        }
    } else {
        foreach ($path in $ExecutablePaths) { $paths += Resolve-ProxyOnlyProgram $path }
    }
    if (-not $paths.Count) {throw 'No executable selected.'}
    $aliases = @()
    if (@($PhysicalInterfaceAliases | Where-Object { $null -ne $_ }).Count) {
        $physical = @(Get-NetAdapter -Physical -ErrorAction Stop | ForEach-Object { $_.Name })
        foreach ($alias in $PhysicalInterfaceAliases) {
            if (-not $alias -or $alias -eq 'Any' -or $alias -match '[*?\[\]|,\x00-\x1f]' -or $alias -notin $physical) {
                throw 'Expected an exact, existing physical interface alias.'
            }
            if ($alias -notin $aliases) { $aliases += $alias }
        }
    }
    $group = "ClaudeSafety.ProxyOnly.$AppId"
    $batch = [guid]::NewGuid().ToString('N')
    $kinds = @('IPv4','IPv6')
    if ($aliases.Count) { $kinds += 'Interface' }
    $index=0
    $unique=@($paths | Sort-Object -Unique)
    $count=$unique.Count*$kinds.Count
    foreach ($program in $unique) {
        $index++
        foreach ($kind in $kinds) {
            $name = "$group.$batch.$count.$index.$kind"
            $interfaces = @()
            if ($kind -eq 'Interface') { $interfaces=$aliases }
            # Firewall registry serialization uses "|" as a field delimiter.
            $metadata = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("$program|$($interfaces -join ',')"))
            [pscustomobject]@{
                Name=$name; Group=$group; DisplayName="ProxyOnly $AppId #$index $kind"
                Description="ClaudeSafety/v1 $name $metadata"
                Program=$program; Kind=$kind; RemoteAddress=@(Get-ProxyOnlyRanges $kind)
                InterfaceAlias=$interfaces
            }
        }
    }
}

function Read-ProxyOnlyMarker($Rule) {
    $parts = ([string]$Rule.Description).Split(' ')
    if ($parts.Count -ne 3 -or $parts[0] -cne 'ClaudeSafety/v1' -or $parts[1] -cne $Rule.Name) {
        throw 'Invalid rule marker.'
    }
    $data = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($parts[2])).Split('|')
    if ($data.Count -ne 2 -or $data[0] -notmatch '\A[A-Za-z]:\\[^:*?"<>|\x00-\x1f]+\.exe\z') {
        throw 'Invalid rule application metadata.'
    }
    return [pscustomobject]@{Program=$data[0]; Aliases=$data[1]}
}

function Get-ProxyOnlyOwnedRules([string]$AppId) {
    Assert-ProxyOnlyAppId $AppId
    $group = "ClaudeSafety.ProxyOnly.$AppId"
    $pattern = '\A'+[regex]::Escape($group)+'\.[a-f0-9]{32}\.[1-9]\d*\.([1-9]\d*)\.(IPv4|IPv6|Interface)\z'
    $rules = @(Get-NetFirewallRule -PolicyStore PersistentStore -Name "$group.*" -ErrorAction Stop)
    foreach ($rule in $rules) {
        if ($rule.Name -notmatch $pattern) { throw 'Unrecognized local rule in reserved namespace.' }
        $index=$Matches[1]; $kind=$Matches[2]
        $marker = Read-ProxyOnlyMarker $rule
        if ($rule.Group -ne $group -or $rule.DisplayName -ne "ProxyOnly $AppId #$index $kind" -or
            ($kind -eq 'Interface') -ne [bool]$marker.Aliases -or
            $rule.Direction -ne 'Outbound' -or $rule.Action -ne 'Block' -or $rule.PolicyStoreSourceType -ne 'Local') {
            throw 'Local rule identity mismatch. Inspect manually before making changes.'
        }
        $app = @(Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $rule -ErrorAction Stop)
        if ($app.Count -ne 1 -or [Environment]::ExpandEnvironmentVariables($app[0].Program) -ne $marker.Program) {
            throw 'The local rule application no longer matches its ownership record.'
        }
    }
    return $rules
}

function Test-ProxyOnlyGeneration([object[]]$Rules) {
    # Only call with rows already validated by Get-ProxyOnlyOwnedRules.
    # An enabled, but incomplete generation is not a usable rollback target.
    if (-not $Rules.Count) {return $false}
    $first=$Rules[0].Name.Split('.')
    $byIndex=@{}
    $byPath=@{}
    foreach ($rule in $Rules) {
        $parts=$rule.Name.Split('.')
        if ($parts.Count -ne 7 -or $parts[3] -ne $first[3] -or [int]$parts[4] -ne $Rules.Count) {return $false}
        $index=[int]$parts[5]
        $kind=$parts[6]
        $path=(Read-ProxyOnlyMarker $rule).Program
        if (-not $byIndex.ContainsKey($index)) {
            if ($byPath.ContainsKey($path)) {return $false}
            $byIndex[$index]=@{Path=$path; Kinds=@()}
            $byPath[$path]=$true
        }
        $row=$byIndex[$index]
        if ($path -ne $row.Path -or $kind -in $row.Kinds) {return $false}
        $row.Kinds+=$kind
    }
    foreach ($index in 1..$byIndex.Count) {
        $kinds=$byIndex[$index].Kinds
        if ('IPv4' -notin $kinds -or 'IPv6' -notin $kinds -or $kinds.Count -ne $byIndex[1].Kinds.Count) {return $false}
    }
    return $true
}

# Windows can return a prefix instead of a range, or expand IPv6 notation.
function ConvertTo-ProxyOnlyRange([string]$Address) {
    $parts=$Address -split '[-/]'
    if ($parts.Count -ne 2) {throw 'Expected an IP range or prefix.'}
    $start=[Net.IPAddress]::Parse($parts[0]).GetAddressBytes()
    if ($Address.Contains('-')) {
        $end=[Net.IPAddress]::Parse($parts[1]).GetAddressBytes()
    } else {
        $end=$start.Clone()
        $prefix=[int]$parts[1]
        if ($prefix -lt 0 -or $prefix -gt $start.Length*8) {throw 'Invalid prefix.'}
        for ($bit=$prefix; $bit -lt $start.Length*8; $bit++) {
            $i=$bit -shr 3
            $mask=128 -shr ($bit % 8)
            $start[$i]=$start[$i] -band (255 - $mask)
            $end[$i]=$end[$i] -bor $mask
        }
    }
    return [BitConverter]::ToString($start)+':'+[BitConverter]::ToString($end)
}

function Test-ProxyOnlyActiveRule($Rule, $Expected) {
    if ($Rule.Name -ne $Expected.Name -or $Rule.Description -cne $Expected.Description -or
        $Rule.Group -ne $Expected.Group -or $Rule.PolicyStoreSourceType -ne 'Local' -or
        $Rule.Enabled -ne 'True' -or $Rule.Direction -ne 'Outbound' -or $Rule.Action -ne 'Block' -or
        $Rule.Profile -ne 'Any' -or $Rule.PrimaryStatus -ne 'OK' -or $Rule.PolicyAppId -or
        $Rule.RemoteDynamicKeywordAddresses -or $Rule.Platform -or $Rule.Owner) {return $false}
    $states = @($Rule.EnforcementStatus -split '[,\s]+' | Where-Object {$_})
    if ('Enforced' -notin $states -or @($states | Where-Object {$_ -notin 'Enforced','ProfileInactive'}).Count) {return $false}
    $query = @{AssociatedNetFirewallRule=$Rule; ErrorAction='Stop'}
    $app=Get-NetFirewallApplicationFilter @query
    $addr=Get-NetFirewallAddressFilter @query
    $ports=Get-NetFirewallPortFilter @query
    $adapter=Get-NetFirewallInterfaceFilter @query
    $type=Get-NetFirewallInterfaceTypeFilter @query
    $service=Get-NetFirewallServiceFilter @query
    $sec=Get-NetFirewallSecurityFilter @query
    foreach ($filter in $app,$addr,$ports,$adapter,$type,$service,$sec) {
        if ($null -eq $filter -or @($filter).Count -ne 1) {return $false}
    }
    if ([Environment]::ExpandEnvironmentVariables($app.Program) -ne $Expected.Program -or
        ($app.Package -and $app.Package -ne 'Any') -or $ports.Protocol -ne 'Any' -or
        $ports.DynamicTarget -ne 'Any' -or $service.Service -ne 'Any' -or $type.InterfaceType -ne 'Any' -or
        $sec.Authentication -ne 'NotRequired' -or $sec.Encryption -ne 'NotRequired') {return $false}
    foreach ($field in 'LocalPort','RemotePort') {if (($ports.$field -join ',') -ne 'Any') {return $false}}
    foreach ($field in 'LocalUser','RemoteUser','RemoteMachine') {if (($sec.$field -join ',') -ne 'Any') {return $false}}
    if (($addr.LocalAddress -join ',') -ne 'Any') {return $false}
    if ($Expected.Kind -eq 'Interface') {
        return (($addr.RemoteAddress -join ',') -eq 'Any' -and
            (($adapter.InterfaceAlias | Sort-Object) -join ',') -eq (($Expected.InterfaceAlias | Sort-Object) -join ','))
    }
    if (($adapter.InterfaceAlias -join ',') -ne 'Any') {return $false}
    $wanted=@($Expected.RemoteAddress | ForEach-Object { ConvertTo-ProxyOnlyRange $_ } | Sort-Object)
    try { $actual=@($addr.RemoteAddress | ForEach-Object { ConvertTo-ProxyOnlyRange $_ } | Sort-Object) }
    catch {return $false}
    return (($wanted -join ',') -eq ($actual -join ','))
}

# Use effective firewall profiles only. Never log adapter aliases or network names.
# An excluded alias without a matching default route may still carry split routes.
function Get-ProxyOnlyInterfaceStatus([object[]]$Profiles) {
    $invalid=$Profiles.Count -ne 3
    $excluded=@{}
    foreach($name in 'Domain','Private','Public'){
        $rows=@($Profiles | Where-Object Name -eq $name)
        if($rows.Count -ne 1){$invalid=$true;continue}
        $field=$rows[0].PSObject.Properties['DisabledInterfaceAliases']
        if(-not $field){$invalid=$true;continue}
        # Property syntax can silently turn a failing getter into a null value.
        try {$aliases=$field.get_Value()} catch {$invalid=$true;continue}
        # A present but unset String[] can be null, empty or a single NotConfigured.
        if($null -eq $aliases){continue}
        if($aliases -isnot [string] -and $aliases -isnot [array]){$invalid=$true;continue}
        $values=@($aliases)
        if($values.Count -eq 1 -and $values[0] -is [string] -and $values[0] -eq 'NotConfigured'){continue}
        foreach($alias in $values){
            if($alias -isnot [string] -or [string]::IsNullOrWhiteSpace($alias) -or
               $alias -eq 'NotConfigured' -or $alias -match '[\x00-\x1f*?]'){$invalid=$true;continue}
            $excluded[$name]+= @($alias)
        }
    }
    if(-not $excluded.Count){
        if($invalid){return 'unreadable'}
        return 'clear'
    }
    try {
        $routes=@(Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop |
            Where-Object {$_.DestinationPrefix -in '0.0.0.0/0','::/0' -and $_.State -notin 'Dead','Invalid'})
        $connections=@(Get-NetConnectionProfile -ErrorAction Stop)
        foreach($route in $routes){
            if($route.InterfaceIndex -notmatch '^[1-9][0-9]*$' -or $route.InterfaceAlias -isnot [string]){continue}
            $network=@($connections | Where-Object {$_.InterfaceIndex -eq $route.InterfaceIndex})
            if($network.Count -ne 1 -or $network[0].InterfaceAlias -ne $route.InterfaceAlias){continue}
            $category=switch([string]$network[0].NetworkCategory){
                'DomainAuthenticated' {'Domain'}
                'Private' {'Private'}
                'Public' {'Public'}
                default {''}
            }
            if($category -and $route.InterfaceAlias -in $excluded[$category]){return 'excluded'}
        }
    } catch {return 'uncertain'}
    return 'uncertain'
}

function Get-ProxyOnlyCoverage {
    param([string]$AppId, [object[]]$Plan)
    Assert-ProxyOnlyAppId $AppId
    $result=[ordered]@{Status='unknown'; Rules=@(); Programs=@(); Reasons=@()}
    try {
        if (-not $PSBoundParameters.ContainsKey('Plan')) {
            $owned=@(Get-ProxyOnlyOwnedRules $AppId)
            if (-not $owned.Count) { $result.Status='absent'; return [pscustomobject]$result }
            if (-not (Test-ProxyOnlyGeneration $owned)) {
                $result.Reasons+='Incomplete rule set or multiple generations. Review the entire AppId.'
            }
            $Plan=@(foreach ($rule in $owned) {
                $marker=Read-ProxyOnlyMarker $rule
                $kind=$rule.Name.Split('.')[-1]
                [pscustomobject]@{
                    Name=$rule.Name; Group=$rule.Group; Description=$rule.Description; Kind=$kind
                    Program=$marker.Program; InterfaceAlias=$marker.Aliases.Split(','); RemoteAddress=@(Get-ProxyOnlyRanges $kind)
                }
            })
        }
        if (-not $Plan.Count) { throw 'No rule plan' }
        $result.Programs=@($Plan.Program | Sort-Object -Unique)
        $profiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
        foreach ($profileName in 'Domain','Private','Public') {
            $p=@($profiles | Where-Object Name -eq $profileName)
            if ($p.Count -ne 1 -or $p[0].Enabled -ne 'True' -or $p[0].AllowLocalFirewallRules -eq 'False') {
                $result.Reasons+="Check $profileName firewall state and local policy merge."
            }
        }
        $interfaces=Get-ProxyOnlyInterfaceStatus $profiles
        if($interfaces -eq 'excluded'){$result.Reasons+='An active default route uses an interface excluded from its firewall profile.'}
        $active=@(Get-NetFirewallRule -PolicyStore ActiveStore -TracePolicyStore -Name "ClaudeSafety.ProxyOnly.$AppId.*" -ErrorAction Stop)
        foreach ($item in $Plan) {
            $found=@($active | Where-Object Name -eq $item.Name)
            $valid=$found.Count -eq 1 -and (Test-ProxyOnlyActiveRule $found[0] $item)
            if (-not $valid) {$result.Reasons+="Missing, inactive or changed rule: $($item.Name)"}
            $result.Rules+=[pscustomobject]@{Name=$item.Name;Program=$item.Program;Kind=$item.Kind;Valid=$valid}
        }
        foreach ($program in $result.Programs) {
            $kinds=@($result.Rules | Where-Object { $_.Program -eq $program -and $_.Valid } | ForEach-Object { $_.Kind })
            if ('IPv4' -notin $kinds -or 'IPv6' -notin $kinds) { $result.Reasons+='Incomplete dual-stack coverage.' }
            try {
                $paths=@(Resolve-ProxyOnlyProgram $program)
                if (@($paths | Where-Object {$_ -notin $result.Programs}).Count) { $result.Reasons+='Directory junction target changed.' }
            } catch { $result.Reasons+='Executable missing, unreadable or moved.' }
        }
        $result.Status=if($result.Reasons.Count){'review'}elseif($interfaces -eq 'clear'){'pass'}else{'unknown'}
        if($interfaces -eq 'uncertain'){$result.Reasons+='Firewall interface exclusions exist. Coverage of all possible routes is unverified.'}
        if($interfaces -eq 'unreadable'){$result.Reasons+='Unable to verify effective firewall interface exclusions.'}
    } catch {
        $result.Status='unknown'
        $result.Reasons+='Unable to verify local ownership or effective policy: '+$_.Exception.GetType().Name
    }
    return [pscustomobject]$result
}

function Get-ProxyOnlyRuntimeCoverage {
    # A healthy old EXE is not proof that a running replacement is covered.
    # A caller may reuse one rules-only Test-ProxyOnly report for each AppId.
    param(
        [string[]]$ExecutablePaths=@(),
        [string[]]$AppIds=@('Firefox'),
        [object[]]$Coverage,
        [string[]]$RuntimePaths,
        [switch]$RuntimeIncomplete
    )
    $ids=@($AppIds | Sort-Object -Unique)
    if (-not $ids.Count) {$ids=@('Firefox')}
    $result=[ordered]@{
        Status='unknown'; Reasons=@(); AppIds=$ids; RuleNames=@()
        Programs=@(); RuntimePaths=@(); MissingPaths=@()
        RuntimeIncomplete=[bool]$RuntimeIncomplete
    }
    try {
        $states=@()
        $protected=@()
        $expected=@($ExecutablePaths | Sort-Object -Unique)
        if ($PSBoundParameters.ContainsKey('Coverage') -and $Coverage.Count -ne $ids.Count) {
            throw 'A policy result is missing.'
        }
        foreach ($id in $ids) {
            Assert-ProxyOnlyAppId $id
            if ($PSBoundParameters.ContainsKey('Coverage')) {
                $rows=@($Coverage | Where-Object {$_.AppId -eq $id})
                if ($rows.Count -ne 1) {throw 'Policy identity mismatch.'}
                $policy=$rows[0]
                $states+=[string]$policy.Configuration
                $result.RuleNames+=@($policy.RuleNames | Where-Object {$_})
                if ($policy.PSObject.Properties['ProtectedPrograms']) {
                    $protected+=@($policy.ProtectedPrograms)
                } else {
                    $protected+=@($policy.Programs | Where-Object { $_ -notin $policy.Uncovered })
                }
            } else {
                $policy=Get-ProxyOnlyCoverage -AppId $id
                $states+=[string]$policy.Status
                $result.RuleNames+=@($policy.Rules | ForEach-Object {$_.Name} | Where-Object {$_})
                $protected+=@($policy.Programs)
            }
            $result.Reasons+=@($policy.Reasons | Where-Object {$_})
        }
        $result.RuleNames=@($result.RuleNames | Sort-Object -Unique)
        $result.Programs=@($protected | Where-Object {$_} | Sort-Object -Unique)
        $names=@(($expected + $result.Programs) | ForEach-Object { [IO.Path]::GetFileNameWithoutExtension($_) } | Sort-Object -Unique)
        if (-not $PSBoundParameters.ContainsKey('RuntimePaths')) {
            $RuntimePaths=@()
            try {
                # Enumerate once. Get-Process -Name can throw when no instance is running.
                $processes=@(Get-Process -ErrorAction Stop | Where-Object {$_.ProcessName -in $names})
                foreach ($process in $processes) {
                    try {
                        $path=$process.Path
                        if ($path) {$RuntimePaths+=$path} else {$result.RuntimeIncomplete=$true}
                    } catch {$result.RuntimeIncomplete=$true}
                }
            } catch {$result.RuntimeIncomplete=$true}
        }
        $result.RuntimePaths=@($RuntimePaths | Where-Object {
            $_ -and [IO.Path]::GetFileNameWithoutExtension($_) -in $names
        } | Sort-Object -Unique)
        if ($result.RuntimeIncomplete) {$result.Reasons+='At least one selected process path could not be read.'}
        $selected=@(($expected + $result.RuntimePaths) | Sort-Object -Unique)
        foreach ($path in $selected) {
            $resolved=@($path)
            try {
                $aliases=@(Resolve-ProxyOnlyProgram -Path $path)
                if (-not $aliases.Count) {throw 'No executable'}
                $resolved+=$aliases
            } catch {
                $result.Reasons+='An expected or running executable was missing or unreadable.'
                $result.RuntimeIncomplete=$true
            }
            $result.MissingPaths+=@($resolved | Where-Object {$_ -notin $result.Programs})
        }
        $result.MissingPaths=@($result.MissingPaths | Sort-Object -Unique)
        if ('review' -in $states) {
            $result.Status='review'
        } elseif (@($states | Where-Object {$_ -notin @('absent','pass')}).Count) {
            $result.Reasons+='At least one policy could not be verified.'
        } elseif ($result.RuntimeIncomplete) {
            $result.Reasons+='Runtime coverage is incomplete.'
        } elseif (-not $expected.Count) {
            $result.Reasons+='No expected application was provided.'
        } elseif ('absent' -in $states) {
            if ('pass' -in $states) {$result.Status='review'} else {$result.Status='absent'}
            $result.Reasons+='One or more requested policy groups are absent.'
        } elseif ($result.MissingPaths.Count) {
            $result.Status='review'
            $result.Reasons+='An expected application or another running copy has paths outside the selected rules.'
        } else {
            $result.Status='pass'
        }
    } catch {
        $result.Status='unknown'
        $result.Reasons+='Unable to compare running applications with selected rules.'
    }
    return [pscustomobject]$result
}
