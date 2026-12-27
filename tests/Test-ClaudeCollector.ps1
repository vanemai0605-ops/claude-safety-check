# Offline fixtures only. Never invoke the live collector or inspect user data.
$ErrorActionPreference='Stop'
$skill=Join-Path (Split-Path $PSScriptRoot -Parent) 'claude-safety-check'
. (Join-Path $skill 'scripts\Collector.Common.ps1')
. (Join-Path $skill 'scripts\ProxyOnly.Common.ps1')
function Assert-Collector([bool]$ok,[string]$label) {
    if(-not $ok){throw "Failed: $label"}
    "PASS $label"
}
$dir=Join-Path ([IO.Path]::GetTempPath()) ('ClaudeCollector-' + [guid]::NewGuid().ToString('N'))
$ini=Join-Path $dir 'profiles.ini'
$good=Join-Path $dir 'settings.json'
$other=Join-Path $dir 'other.json'
$log=Join-Path $dir 'log.jsonl'
New-Item -ItemType Directory -Path $dir | Out-Null
try{
    $html=[IO.File]::ReadAllText((Join-Path $skill 'assets\firefox\check.html'))
    Assert-Collector ($html -notmatch '(?i)\bhref\s*=|https?://|window\.open' -and $html.Contains('Claude 安心使用')) 'local check page directs users to guarded shortcut'
    Assert-Collector (@(Get-ClaudeProfileInventory $ini).Count -eq 0) 'missing profile inventory'
    $noDigest=$false
    try{$null=Get-ClaudeFileDigest $ini}catch{$noDigest=$true}
    Assert-Collector $noDigest 'missing input cannot be approved as a digest'
    [IO.File]::WriteAllBytes($ini,[byte[]](97,98,99))
    $digest=& {
        function Get-FileHash {throw 'PowerShell 5.1 module unavailable'}
        Get-ClaudeFileDigest $ini
    }
    Assert-Collector ($digest -ceq 'BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD') 'same SHA-256 with no PowerShell hash module'
    $single=@('[General]','Version=2','[Profile0]','Name=ClaudeSafe','Path=Profiles/test','IsRelative=1','[InstallABCD]','Default=Profiles/test')
    [IO.File]::WriteAllLines($ini,[string[]]$single)
    $profiles=@(Get-ClaudeProfileInventory $ini)
    Assert-Collector ($profiles.Count -eq 1 -and $profiles[0].Name -eq 'ClaudeSafe' -and $profiles[0].Path -eq 'Profiles/test' -and -not $profiles[0].Default) 'single profile excludes install metadata'
    [IO.File]::WriteAllLines($ini,[string[]]($single+@('[Profile4]','Name=other','IsRelative=0','Path=C:\Samples\other')))
    $profiles=@(Get-ClaudeProfileInventory $ini)
    Assert-Collector ($profiles.Count -eq 2 -and $profiles[1].Path -eq 'C:\Samples\other') 'second profile flushed at EOF'

    $settings=[pscustomobject]@{ProxyEnable=1;ProxyServer='http://fixtureSecret:x@example.invalid';AutoConfigURL='https://example.invalid?token=fixtureSecret'}
    $vars=@{ALL_PROXY='socks5://fixtureSecret@example.invalid';NO_PROXY='example.invalid';OTHER='fixtureSecret'}
    $proxy=@(Get-ClaudeProxyInventory $settings 'fixtureSecret' $vars) -join ' '
    Assert-Collector ($proxy.Contains('Windows=on') -and $proxy.Contains('ALL_PROXY') -and $proxy.Contains('NO_PROXY')) 'proxy setting presence'
    Assert-Collector ($proxy -notmatch 'example\.invalid|fixtureSecret|OTHER') 'no proxy values or unrelated environment variables'
    Assert-Collector (@(Get-ClaudeProxyInventory $null '' @{}).Count -eq 0) 'no evidence when all inputs absent'

    $a=Get-ClaudeContextHash @('a|b','c')
    $b=Get-ClaudeContextHash @('a','b|c')
    Assert-Collector ($a -match '^[a-f0-9]{64}$' -and $a -ne $b) 'delimiter-safe hash'
    $net=Get-ClaudeNetworkKey 'profile' @('fixtureSecret','7892') $true
    Assert-Collector ($net -match '^[a-f0-9]{64}$' -and $net -eq (Get-ClaudeNetworkKey 'profile' @('fixtureSecret','7892') $true)) 'stable opaque network key'
    Assert-Collector ($net -ne (Get-ClaudeNetworkKey 'other' @('fixtureSecret','7892') $true) -and $net -ne (Get-ClaudeNetworkKey 'profile' @('fixtureSecret','7893') $true)) 'profile or port change invalidates confirmation'
    Assert-Collector (-not (Get-ClaudeNetworkKey '' @('port') $true) -and -not (Get-ClaudeNetworkKey 'p' @() $true) -and -not (Get-ClaudeNetworkKey 'p' @('port') $false)) 'no reusable key with missing evidence'
    Assert-Collector (-not (Get-ClaudeFileStamp $dir) -and -not (Get-ClaudeFileStamp $good)) 'directories and missing files have no stamp'

    $s=Get-ClaudePermissions @($good)
    Assert-Collector ($s.present -eq 0 -and $s.unreadable -eq 0) 'missing settings'
    [IO.File]::WriteAllText($good,'{}')
    $stamp=Get-ClaudeFileStamp $good
    $s=Get-ClaudePermissions @($good)
    Assert-Collector ($s.present -eq 1 -and $s.unreadable -eq 0 -and $s.allow -eq 0 -and $s.deny -eq 0) 'no declared rules'
    [IO.File]::WriteAllText($good,'{"permissions":{"allow":["Read","fixtureSecret"],"ask":["Bash"],"deny":["Write"]}}')
    Assert-Collector ($stamp -and $stamp -ne (Get-ClaudeFileStamp $good)) 'metadata change invalidates file stamp'
    [IO.File]::WriteAllText($other,'{"permissions":{"deny":["Edit"]}}')
    $s=Get-ClaudePermissions @($good,$good,$other)
    Assert-Collector ($s.present -eq 2 -and $s.unreadable -eq 0 -and $s.allow -eq 2 -and $s.ask -eq 1 -and $s.deny -eq 2) 'counts each file once, including singleton arrays'
    Assert-Collector (($s | ConvertTo-Json -Compress) -notmatch 'fixtureSecret|Bash|Write|Edit|Read"') 'permission summary contains no user rules'
    $invalid=@('','{','null','false','"test"','[]','[{}]','{"permissions":null}','{"permissions":false}','{"permissions":[{}]}',
        '{"permissions":{"allow":null}}','{"permissions":{"ask":"Bash"}}','{"permissions":{"allow":["x"," "]}}',
        '{"permissions":{"allow":["x",false]}}','{"permissions":{"allow":["x"],"deny":{}}}')
    foreach($bad in $invalid){
        [IO.File]::WriteAllText($other,$bad)
        $s=Get-ClaudePermissions @($good,$other)
        Assert-Collector ($s.present -eq 2 -and $s.unreadable -eq 1 -and $s.allow -eq 2 -and $s.ask -eq 1 -and $s.deny -eq 1) "invalid file contributes no partial counts [$bad]"
    }

    $procs=@([pscustomobject]@{ProcessName='firefox';Id=11},[pscustomobject]@{ProcessName='other';Id=12})
    function New-FixtureConnection([string]$address,[int]$port=7892,[int]$processId=11,[string]$state='Established'){
        [pscustomobject]@{OwningProcess=$processId;RemoteAddress=$address;RemotePort=$port;State=$state}
    }
    $rows=@(
        New-FixtureConnection '127.0.0.1'
        New-FixtureConnection '::ffff:127.0.0.1'
        New-FixtureConnection '::1'
        New-FixtureConnection '127.0.0.1' 8888
        New-FixtureConnection '198.51.100.1' 443 12
        New-FixtureConnection '198.51.100.1' 443 11 'Closed'
    )
    $connections=Get-ClaudeFirefoxConnections $rows $procs 7892 $true
    Assert-Collector ($connections.Status -eq 'info' -and $connections.Processes -eq 1 -and $connections.ToProxy -eq 2 -and $connections.Remote -eq 0) 'only matching Firefox established connections, normalize IPv4-mapped loopback'
    Assert-Collector ((Get-ClaudeFirefoxConnections $rows $procs 7892 $false).Status -eq 'unknown') 'incomplete connections never labeled verified'
    Assert-Collector ((Get-ClaudeFirefoxConnections @((New-FixtureConnection 'bad')) $procs 7892 $true).Status -eq 'unknown') 'invalid IP gives unknown'
    $rows+=@(New-FixtureConnection '198.51.100.1' 443; New-FixtureConnection '2001:db8::1' 443)
    $connections=Get-ClaudeFirefoxConnections $rows $procs 7892 $false
    Assert-Collector ($connections.Status -eq 'review' -and $connections.Remote -eq 2) 'remote IPv4 and IPv6 override incomplete inventory'
    Assert-Collector (($connections | ConvertTo-Json -Compress) -notmatch '198\.51|2001:db8') 'connection evidence returns counts only'

    Assert-Collector (-not (Get-ClaudeActivity $dir 7).Present) 'empty log inventory'
    $now=[DateTimeOffset]::UtcNow.AddMinutes(-1)
    $event='{"type":"assistant","timestamp":"TIMESTAMP","message":{"role":"assistant","content":[{"type":"tool_use","name":"Read","input":{"secret":"fixtureSecret"}},{"type":"tool_use","name":"fixtureSecret"},{"type":"text","name":"Read"}]}}'
    $current=$event.Replace('TIMESTAMP',$now.ToString('o'))
    $lines=@($current,$event.Replace('TIMESTAMP',$now.AddDays(-12).ToString('o')),$event.Replace('TIMESTAMP',$now.AddDays(1).ToString('o')),
        $current.Replace('"role":"assistant"','"role":"user"'),$current.Replace('"type":"assistant"','"type":"user"'))
    [IO.File]::WriteAllLines($log,[string[]]$lines)
    $activity=Get-ClaudeActivity $dir 7
    Assert-Collector ($activity.Present -and -not $activity.Partial -and $activity.Counts.Read -eq 1 -and $activity.Counts.Other -eq 1 -and $activity.Counts.Count -eq 2) 'only dated assistant tool blocks in requested window'
    Assert-Collector (($activity | ConvertTo-Json -Compress) -notmatch 'fixtureSecret|input|TIMESTAMP') 'unknown tool names and arguments redacted'
    [IO.File]::AppendAllText($log,'{"type":"tool_use",')
    $activity=Get-ClaudeActivity $dir 7
    Assert-Collector ($activity.Partial -and $activity.Counts.Read -eq 1) 'corrupt log marks results partial'

    # Extract only the validator AST to keep this suite independent of host inventory.
    $parserErrors=$null
    $tree=[Management.Automation.Language.Parser]::ParseFile((Join-Path $skill 'scripts\Collect-ClaudeSafety.ps1'),[ref]$null,[ref]$parserErrors)
    # Run just the scope decision with spies, without touching a real profile.
    $addNode=$tree.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Add-Check'},$true)
    $codeBlock=@($tree.EndBlock.Statements|Where-Object {
        $_ -is [Management.Automation.Language.IfStatementAst] -and $_.Clauses[0].Item1.Extent.Text.Trim() -eq '$ChatOnly' -and
        $_.Extent.Text.Contains('Get-ClaudeActivity')
    })
    Assert-Collector ($addNode -and $codeBlock.Count -eq 1) 'chat guard encloses Code reads'
    $chatScope=[scriptblock]::Create('param([bool]$ChatOnly) '+$addNode.Extent.Text+[Environment]::NewLine+
        '$script:Checks=[Collections.Generic.List[object]]::new()'+[Environment]::NewLine+
        'function Get-ClaudeActivity {throw "activity read"}; function Get-ClaudePermissions {throw "permission read"}'+[Environment]::NewLine+
        $codeBlock[0].Extent.Text+[Environment]::NewLine+
        'foreach($id in "account-review","connectors","plugin-access","external-content","external-handler","external-link-test","firefox-default-profile"){Add-Check $id "浏览器隔离" "title" "unknown" "pending" @("old") "tip" $false}'+[Environment]::NewLine+
        'Add-Check "firefox-proxy-guard" "网络链路" "guard" "risk" "missing" @() "tip" $true $true'+[Environment]::NewLine+
        '$script:Checks.ToArray()')
    $sample=@(& $chatScope $true)
    Assert-Collector (@($sample|Where-Object {$_.status -eq 'na' -and $_.automated -and -not $_.blocking -and -not $_.confirmationKey -and -not $_.evidence.Count}).Count -eq 9) 'nine chat exclusions without reading Code'
    Assert-Collector ($sample[-1].status -eq 'risk' -and $sample[-1].blocking) 'proxy risk stays blocking'
    $validator=@($tree.EndBlock.Statements | Where-Object {
        $_ -is [Management.Automation.Language.IfStatementAst] -and $_.Clauses[0].Item1.Extent.Text.Trim() -eq '$ConfigPath'
    })
    Assert-Collector (-not $parserErrors -and $validator.Count -eq 1) 'standalone collector configuration validator'
    $checkConfig=[scriptblock]::Create('param($ConfigPath) '+$validator[0].Extent.Text)
    & $checkConfig (Join-Path $skill 'references\config.example.json')
    Assert-Collector $true 'example configuration accepted'
    [IO.File]::WriteAllText($other,'{"expected":{"languages":["zh-CN"]},"firewall":{"appIds":["Firefox"],"executablePaths":["C:\\Apps\\firefox.exe"]},"claudeCode":{"activityLookbackDays":365}}')
    & $checkConfig $other
    Assert-Collector $true 'valid singleton arrays and maximum days accepted'
    foreach($bad in @('{','null','false','[{}]','{"firefox":false}','{"firewall":{"appIds":["bad/name"]}}',
        '{"expected":{"languages":"zh-CN"}}','{"expected":{"languages":["zh-CN",null]}}','{"expected":{"timeZoneId":"Not a Windows time zone!"}}',
        '{"firewall":{"appIds":"Firefox"}}','{"firewall":{"appIds":[""]}}','{"firewall":{"executablePaths":"C:\\Apps\\firefox.exe"}}',
        '{"firefox":{"profilePath":"relative"}}','{"firefox":{"firefoxPath":"\\\\host\\share\\firefox.exe"}}',
        '{"firewall":{"executablePaths":["C:\\*.exe"]}}','{"claudeCode":{"activityLookbackDays":0}}','{"claudeCode":{"activityLookbackDays":366}}')){
        [IO.File]::WriteAllText($other,$bad)
        $rejected=$false
        try{& $checkConfig $other}catch{$rejected=$true}
        Assert-Collector $rejected "malformed configuration rejected [$bad]"
    }
}finally{
    foreach($file in $ini,$good,$other,$log){[IO.File]::Delete($file)}
    [IO.Directory]::Delete($dir)
}
