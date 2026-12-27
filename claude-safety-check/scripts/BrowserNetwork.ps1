# Local WebRTC runtime check and explicitly enabled network checks.
# Dot-sourcing does not launch applications or send requests.
$script:networkLabels=[ordered]@{
    'proxy-upstream'='DigiLink 上游可用性'
    'ip-change'='公网 IP 变化'
    'firefox-egress'='Firefox 实测出口'
    'ipv4-egress'='IPv4 独立出口'
    'ipv6-egress'='IPv6 独立出口'
    'dns-egress'='DNS 实际解析出口'
    'egress-consistency'='多目标出口地区对比'
}

function Get-ClaudeAuditPath([string]$Name){
    $base=[Environment]::GetFolderPath('LocalApplicationData')
    $dir=Join-Path $base 'ClaudeSafety\Tests'
    $path=Join-Path $dir $Name
    foreach($p in (Join-Path $base 'ClaudeSafety'),$dir,$path){
        if((Test-Path -LiteralPath $p -ErrorAction Stop) -and ([IO.File]::GetAttributes($p) -band [IO.FileAttributes]::ReparsePoint)){throw 'Unsafe state path'}
    }
    return $path
}

function Read-ClaudeBoundRecord([string]$Path){
    if(-not [IO.File]::Exists($Path)){return $null}
    if([IO.FileInfo]::new($Path).Length -gt 16384){throw 'Oversized state'}
    $raw=[IO.File]::ReadAllText($Path)
    if(-not $raw.TrimStart().StartsWith('{')){throw 'Invalid record'}
    return ConvertFrom-Json -InputObject $raw -ErrorAction Stop
}

# Keep outstanding changes and a random revision with the protected readings.
# Missing targets never acknowledge a change on a different route.
function Read-ClaudeAddressHistory([string]$ProfileId){
    $path=Get-ClaudeAuditPath 'egress-history.json'
    $record=Read-ClaudeBoundRecord $path
    $baseline=@{}
    if(-not $record -or $record.profile -cne $ProfileId){return $baseline}
    Add-Type -AssemblyName System.Security -ErrorAction Stop
    $entropy=[Text.Encoding]::UTF8.GetBytes("ClaudeSafety/egress/v1/$ProfileId")
    $encrypted=[Convert]::FromBase64String($record.payload)
    $plain=[Security.Cryptography.ProtectedData]::Unprotect($encrypted,$entropy,'CurrentUser')
    $saved=ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString($plain)) -ErrorAction Stop
    if($saved -isnot [pscustomobject]){throw 'Bad baseline'}
    foreach($p in $saved.PSObject.Properties){
        if($p.Value -isnot [string]){throw 'Bad baseline'}
        if($p.Name -ceq 'revision'){
            if($p.Value -cnotmatch '\A[0-9a-f]{32}\z'){throw 'Bad revision'}
        }elseif($p.Name -cmatch '\A(cloudflare|browser|v4|v6)-(4|6|last|pending)\z'){
            $field=$Matches[2]
            if(($field -eq 'last' -and $p.Value -notin '4','6') -or
               ($field -eq 'pending' -and $p.Value -cne '1') -or
               ($field -in '4','6' -and $p.Value -cnotmatch '\A[0-9a-f]{64}\z')){throw 'Bad baseline'}
        }else{throw 'Bad baseline'}
        $baseline[$p.Name]=$p.Value
    }
    return $baseline
}

function Set-ClaudeUpstreamBinding($Report){
    $item=$Report.checks | Where-Object id -eq 'upstream-loss-test'
    if(-not $item -or -not $item.confirmationKey){return}
    $listener=$Report.checks | Where-Object id -eq 'proxy-listener'
    if($listener -and $listener.status -ne 'pass'){
        $item.confirmationKey=''
        $item.summary='代理监听发生变化，请恢复 DigiLink 后重新核对。'
        return
    }
    $ip=$Report.checks | Where-Object id -eq 'ip-change'
    if($ip.status -in 'review','risk'){
        $item.confirmationKey=''
        $item.summary='检测到出口变化，请先复测发生变化的线路，再核对断线保护。'
        return
    }
    try{
        $history=Read-ClaudeAddressHistory $Report.profileId
        if($history.revision){
            $item.confirmationKey=Get-ClaudeContextHash @('upstream-v2',$item.confirmationKey,$history.revision)
        }
        if(@($history.Keys | Where-Object {$_ -like '*-pending'}).Count){
            $item.confirmationKey=''
            $item.summary='检测到出口变化，请先复测发生变化的线路，再核对断线保护。'
        }
    }catch{
        $item.confirmationKey=''
        $item.summary='无法核对上次出口记录，请先检查公网出口。'
    }
}

function Update-ClaudeAddressHistory($Item,[string]$ProfileId,[hashtable]$Observations){
    if(-not $Observations.Count -or $ProfileId -cnotmatch '\A[a-f0-9]{64}\z'){return}
    $changed=@()
    $wasPending=$false
    try{
        Add-Type -AssemblyName System.Security -ErrorAction Stop
        $path=Get-ClaudeAuditPath 'egress-history.json'
        $entropy=[Text.Encoding]::UTF8.GetBytes("ClaudeSafety/egress/v1/$ProfileId")
        $baseline=Read-ClaudeAddressHistory $ProfileId
        $wasPending=@($baseline.Keys | Where-Object {$_ -like '*-pending'}).Count -gt 0
        $same=0; $first=0
        $labels=@{cloudflare='Cloudflare';browser='Firefox';v4='IPv4';v6='IPv6'}
        foreach($name in $Observations.Keys){
            $reading=$Observations[$name]
            if($name -cnotin $labels.Keys -or $reading.family -notin 4,6 -or
                $reading.fingerprint -isnot [string] -or $reading.fingerprint -cnotmatch '\A[a-f0-9]{64}\z'){throw 'Bad reading'}
            $id="$name-$($reading.family)"
            $last="$name-last"
            if(($baseline[$last] -and $baseline[$last] -ne [string]$reading.family) -or
               ($baseline[$id] -and $baseline[$id] -cne $reading.fingerprint)){
                $changed+=$labels[$name]
                $baseline["$name-pending"]='1'
                $baseline.revision=[guid]::NewGuid().ToString('N')
            }elseif($baseline[$id]){
                $same++
                $baseline.Remove("$name-pending")
            }else{$first++}
            $baseline[$id]=$reading.fingerprint
            $baseline[$last]=[string]$reading.family
        }
        $plain=[Text.Encoding]::UTF8.GetBytes(($baseline|ConvertTo-Json -Compress))
        $cipher=[Security.Cryptography.ProtectedData]::Protect($plain,$entropy,'CurrentUser')
        Write-ClaudePrivateState $path @{profile=$ProfileId;payload=[Convert]::ToBase64String($cipher)}
        $Item.evidence=@("本次新增 $first 个对照，未变 $same 个，变化 $($changed.Count) 个。")
        $Item.remediation='只比较有有效读数的目标。切换节点、动态分配或 IP 协议变化都可能改变结果。'
        $pending=@(foreach($name in $labels.Keys){if($baseline["$name-pending"]){$labels[$name]}})
        if($pending.Count){
            $Item.status='review';$Item.summary='出口曾发生变化，仍需复测 '+(($pending|Sort-Object) -join '、')
            $Item.remediation=if($pending.Count -eq 1 -and $pending[0] -eq 'Cloudflare'){'核对节点后，重新检查 Cloudflare。'}else{'核对节点后，点「Firefox 深度检测」。'}
        }
        elseif($first){$Item.status='info';$Item.summary='已为新目标建立本机对照，下次检测时比较变化。'}
        else{$Item.status='pass';$Item.summary='本轮已测目标与各自上次有效地址相同。'}
    }catch{
        if($changed.Count -or $wasPending){
            $Item.status='review';$Item.summary='出口曾发生变化，本轮未能保存对照。请检查存储后重新深测。'
        }else{
            $Item.status='unknown';$Item.summary='未能读取或保存受保护的本机地址对照。'
        }
    }
}

function Start-ClaudeBrowserSample($Entry,[int]$Port,[bool]$Online){
    $python=Resolve-ClaudeLocalPath (Join-Path $env:USERPROFILE '.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe')
    $worker=Resolve-ClaudeLocalPath (Join-Path $PSScriptRoot 'probe\browser_network.py')
    foreach($file in $worker,$python){
        if(-not [IO.File]::Exists($file) -or [IO.File]::GetAttributes($file) -band [IO.FileAttributes]::ReparsePoint){throw 'Missing helper'}
    }
    $binary=Resolve-ClaudeLocalPath $Entry.FirefoxPath
    if(-not (Test-ClaudeFirefoxBinary $binary)){throw 'Cannot verify Firefox'}
    $mode=if($Online){'deep'}else{'offline'}
    $p=[Diagnostics.Process]::new()
    try{
        $p.StartInfo.FileName=$python
        $p.StartInfo.Arguments='-I -B "'+$worker+'" "'+$binary+'" '+$Port+' '+$mode
        $p.StartInfo.UseShellExecute=$false
        $p.StartInfo.CreateNoWindow=$true
        $p.StartInfo.RedirectStandardOutput=$true
        $p.StartInfo.RedirectStandardError=$true
        if(-not $p.Start()){throw 'Worker not started'}
        $stdout=$p.StandardOutput.ReadToEndAsync()
        $stderr=$p.StandardError.ReadToEndAsync()
        if(-not $p.WaitForExit(55000)){try{$p.Kill()}catch{}; throw 'Worker timed out'}
        if($p.ExitCode -or -not $stdout.Wait(1000) -or -not $stderr.Wait(1000) -or $stderr.Result -or
           $stdout.Result.Length -gt 4096 -or -not $stdout.Result.StartsWith('{')){throw 'Worker failed'}
        return ConvertFrom-Json -InputObject $stdout.Result -ErrorAction Stop
    }finally{$p.Dispose()}
}

function Set-ClaudeRuntimeResult($Item,[bool]$Available,[long]$Utc){
    $Item.status=if($Available){'review'}else{'pass'}
    $Item.summary=if($Available){'临时 Firefox 网页可以使用 WebRTC，请核对专用设置。'}else{'临时 Firefox 页面未发现 WebRTC 连接接口。'}
    $Item.evidence=@('实测 '+[DateTimeOffset]::FromUnixTimeSeconds($Utc).ToLocalTime().ToString('MM-dd HH:mm')+' · 配置与程序不变时最多复用 24 小时。')
    $Item.source='browser-probe'
}

function Set-ClaudeBrowserFindings($Rows,$Sample,[hashtable]$Observed,[string]$ExpectedCountry){
    $countries=@()
    if($Observed.cloudflare){$countries+=$Observed.cloudflare.country}
    foreach($pair in @(@('browser','firefox-egress',0),@('v4','ipv4-egress',4),@('v6','ipv6-egress',6))){
        $name=$pair[0]; $id=$pair[1]; $family=$pair[2]
        $item=$Rows[$id]
        $data=$Sample.$name
        if(-not $data -or $data.family -notin 4,6 -or ($family -and $family -ne $data.family) -or
           $data.fingerprint -isnot [string] -or $data.fingerprint -cnotmatch '\A[0-9a-f]{64}\z'){
            $item.summary='未取得此路径的有效公网地址。不能确认该协议是否可用。'
            continue
        }
        $Observed[$name]=$data
        $item.remediation='这是临时 Firefox 到 IP.SB 的实测，不代表登录窗口或 Claude 站点。'
        $item.summary="IP.SB 已返回 IPv$($data.family) 地址，地区待确认。"
        if(-not (Test-ClaudeRegionCode $data.country)){continue}
        $countries+=$data.country
        $label=[Globalization.RegionInfo]::new([string]$data.country).DisplayName
        $item.summary="IP.SB · $label ($($data.country)) · IPv$($data.family)"
        if($ExpectedCountry){
            if($data.country -ceq $ExpectedCountry){$item.status='pass'}
            else{$item.status='review';$item.summary+="，与预期 $ExpectedCountry 不符。"}
        }else{$item.summary+='，未指定预期地区。'}
    }
    $item=$Rows['egress-consistency']
    $unique=@($countries|Sort-Object -Unique)
    $item.summary="取得 $($countries.Count)/4 个出口地区，暂无法完整比较。"
    $item.remediation='比较 Cloudflare 与 Firefox 的常规、IPv4、IPv6 目标。不同地区可能与上游分流或定位库有关。'
    if($unique.Count -gt 1){$item.status='review';$item.summary='出口地区不一致，请复核。涉及 '+($unique -join '、')}
    elseif($countries.Count -eq 4){$item.status='pass';$item.summary="4 个目标的出口地区一致 ($($unique[0]))。"}
    $item=$Rows['dns-egress']
    $item.summary='未取得可用的 DNS 解析器记录，无法判断实际解析出口。'
    $item.remediation='随机域名测试只能观察递归解析器。公共解析器的位置可能不同于网页出口，差异不能单独证明泄漏。'
    $dns=$Sample.dns
    if($null -eq $dns -or $dns.count -notmatch '\A[1-9]\d{0,2}\z' -or $dns.count -gt 256 -or
       $dns.unlocated -notmatch '\A\d{1,3}\z' -or $dns.unlocated -gt $dns.count -or $dns.countries -isnot [array]){return}
    $cc=@($dns.countries | Sort-Object -Unique)
    foreach($region in $cc){if(-not (Test-ClaudeRegionCode $region)){return}}
    if($cc.Count -gt ($dns.count-$dns.unlocated)){return}
    $item.summary="bash.ws 观察到 $($dns.count) 个 DNS 解析器。"
    if($cc.Count){$item.summary+='地区 '+($cc -join '、')}
    if($dns.unlocated){$item.summary+="，另有 $($dns.unlocated) 个地区未知。"}
    if($ExpectedCountry -and @($cc|Where-Object {$_ -ne $ExpectedCountry}).Count){$item.status='review'}
    elseif($ExpectedCountry -and $cc.Count -eq 1 -and $dns.unlocated -eq 0){$item.status='pass'}
}

function Reset-ClaudeChangedListener($Rows,[hashtable]$Observed){
    foreach($id in @('public-egress')+@($script:networkLabels.Keys)){
        $Rows[$id].status='unknown'
        $Rows[$id].summary='检测期间无法继续确认代理，结果已作废。'
        $Rows[$id].evidence=@()
    }
    Reset-ClaudeListenerProof $Rows.Values
    $Observed.Clear()
}

function Invoke-ClaudeNetworkAudit {
    param($Report,$Entry,[string]$BrowserStamp,[string]$UserStamp,[switch]$Simple,[switch]$Deep,[string]$ExpectedCountry)
    $rows=@{}
    foreach($item in $Report.checks){$rows[$item.id]=$item}
    $rtc=$rows['webrtc-runtime']
    $observed=@{}
    $online=$Simple -or $Deep
    $ready=$rows['windows-firewall'].status -eq 'pass' -and $rows['firewall-coverage'].status -eq 'pass'
    if($online){
        $Report.mode=if($Deep){'browser-network'}else{'proxy-egress'}
        foreach($id in @('public-egress')+@($script:networkLabels.Keys)){
            $isProxy=$id -in 'public-egress','proxy-upstream','ip-change'
            if($isProxy -or $Deep){
                $item=$rows[$id]; $item.automated=$true
                $item.source=if($isProxy){'egress'}else{'browser-probe'}
                $item.summary='未获得有效结果。请核对专用配置、代理和防火墙。'
            }
        }
    }
    $mutex=$null; $held=$false
    try{
        $mutex=[Threading.Mutex]::new($false,'Local\ClaudeSafeDisconnectProbe')
        try{$held=$mutex.WaitOne(0)}catch [Threading.AbandonedMutexException]{$held=$true}
        if(-not $held){$rtc.summary='其他实测正在运行，本轮暂不启动临时 Firefox。';return}
        if($online -and $ready){
            Invoke-ClaudePublicEgress -Report $Report -ExpectedCountry $ExpectedCountry -Observation $observed
            $up=$rows['proxy-upstream']
            if($observed.cloudflare){
                $up.status='pass';$up.summary="DigiLink 端口 $($Report.proxyPort) 已转发本次 HTTPS 请求。"
            }else{$up.summary='未取得经核对的上游响应。端口监听不能单独证明可以联网。'}
            $up.remediation='只验证到 Cloudflare 的请求，无法证明所有站点均可访问。'
        }
        if(-not $ready -or -not $Entry.Valid -or -not $UserStamp -or -not $BrowserStamp -or
            $rows['firefox-update'].status -ne 'pass'){
            $rtc.summary='需先确认签名、专用设置和防火墙，未启动临时 Firefox。';return
        }
        $source=Join-Path (Split-Path $PSScriptRoot -Parent) 'assets\firefox\user.js'
        $worker=Join-Path $PSScriptRoot 'probe\browser_network.py'
        $template=[IO.File]::ReadAllText($source).Replace('__PROXY_PORT__',"$($Report.proxyPort)")
        $current=[IO.File]::ReadAllText((Join-Path $Entry.ProfilePath 'user.js'))
        $a=@($template -split '\r?\n'|ForEach-Object {$_.Trim()}|Where-Object {$_ -and -not $_.StartsWith('//')})
        $b=@($current -split '\r?\n'|ForEach-Object {$_.Trim()}|Where-Object {$_ -and -not $_.StartsWith('//')})
        if(($a -join "|") -cne ($b -join "|")){
            $rtc.summary='专用偏好与模板不符，无法使用临时 Firefox 代表该配置。';return
        }
        $binding=Get-ClaudeContextHash @($Report.profileId,$BrowserStamp,$UserStamp,(Get-ClaudeFileDigest $worker),(Get-ClaudeFileDigest $source))
        $cachePath=Get-ClaudeAuditPath 'webrtc-runtime.json'
        $now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        if(-not $Deep){
            $cache=$null
            try{$cache=Read-ClaudeBoundRecord $cachePath}catch{}
            if($cache.binding -ceq $binding -and $cache.available -is [bool] -and ($cache.utc -is [int] -or $cache.utc -is [long]) -and
                $cache.utc -le $now -and $cache.utc -gt ($now-86400)){
                Set-ClaudeRuntimeResult $rtc $cache.available $cache.utc
                return
            }
        }
        $live=[bool]($Deep -and $observed.cloudflare -and $rows['proxy-extensions'].status -eq 'pass')
        if($live -and -not (Test-ClaudeEgressListener -Port $Report.proxyPort -OwnerId $Report.listenerPid)){
            Reset-ClaudeChangedListener $rows $observed
            $rtc.summary='代理监听未通过复核，未启动临时 Firefox。'
            return
        }
        $rtc.summary='未取得临时 Firefox 自检结果。请核对安装位置和 Codex Python 运行环境。'
        try{Write-ClaudePrivateState $cachePath @{binding=$binding;utc=$now;pending=$true}}catch{}
        try{
            $sample=Start-ClaudeBrowserSample $Entry $Report.proxyPort $live
        }finally{
            if($live -and -not (Test-ClaudeEgressListener -Port $Report.proxyPort -OwnerId $Report.listenerPid)){
                Reset-ClaudeChangedListener $rows $observed
                $live=$false
            }
        }
        if($sample.rtc -isnot [bool] -or (Get-ClaudeFileStamp $Entry.FirefoxPath) -ne $BrowserStamp -or
           (Get-ClaudeFileDigest (Join-Path $Entry.ProfilePath 'user.js')) -ne $UserStamp){return}
        Set-ClaudeRuntimeResult $rtc $sample.rtc $now
        try{Write-ClaudePrivateState $cachePath @{binding=$binding;utc=$now;available=$sample.rtc}}catch{}
        if($live -and -not $sample.rtc){
            Set-ClaudeBrowserFindings $rows $sample $observed $ExpectedCountry
        }
    }catch{
        $rtc.summary='无法完整核对浏览器运行环境，请检查本机组件及专用配置。'
        $rtc.status='unknown'
    }finally{
        if($held){
            try{if($online){Update-ClaudeAddressHistory $rows['ip-change'] $Report.profileId $observed}}finally{$mutex.ReleaseMutex()}
        }
        if($mutex){$mutex.Dispose()}
    }
}
