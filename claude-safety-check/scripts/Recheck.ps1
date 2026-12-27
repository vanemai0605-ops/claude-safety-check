#Requires -Version 5.1
# A local interface and the proxy's public exit can use different protocol families.
function Get-ClaudeIpv6State {
    param([object[]]$Addresses,[object[]]$Routes,[bool]$AddressRead,[bool]$RouteRead)
    $result=[pscustomobject]@{Status='unknown'; Summary='未读全网卡和默认路由，无法判断本机 IPv6。'; Evidence=@()}
    if(-not ($AddressRead -and $RouteRead)){return $result}
    $count=0
    foreach($row in $Addresses){
        $ip=$null
        if(-not [Net.IPAddress]::TryParse([string]$row.IPAddress,[ref]$ip)){return $result}
        if($ip.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6 -and
            ($ip.GetAddressBytes()[0] -band 224) -eq 32){$count++}
    }
    $defaults=@($Routes|Where-Object DestinationPrefix -eq '::/0').Count
    $result.Status='info'
    $result.Summary=if(-not $defaults){'电脑当前没有 IPv6 默认路由。代理出口仍可能使用 IPv6。'}
        elseif(-not $count){'有 IPv6 默认路由，未见常用公网段的本机地址。实际出口待测。'}
        else{'电脑有 IPv6 地址和默认路由。实际出口请看单独的联网检测。'}
    $result.Evidence=@("本机首选 IPv6 地址（2000::/3）$count 个 · IPv6 默认路由 $defaults 条",'只读本机设置，未测试连通性。')
    return $result
}

function Get-ClaudeWindowsBuildStamp {
    try{
        $v=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop
        if([string]$v.CurrentBuildNumber -match '^\d{4,7}$' -and [string]$v.UBR -match '^\d{1,9}$'){
            return Get-ClaudeContextHash @('windows',$v.CurrentBuildNumber,$v.UBR)
        }
    }catch{}
    return ''
}

# Persist only four fingerprints and per-component change times. Keep the notification
# visible through subsequent local refreshes. Never take version stability as a pass.
function Get-ClaudeVersionSnapshot {
    param([string]$FirefoxStamp,[string]$CoreStamp,[string]$ClientStamp,
          [string]$WindowsStamp=(Get-ClaudeWindowsBuildStamp),[switch]$ReadOnly)
    $result=[pscustomobject]@{Status='unknown';Summary='未读全 Windows、Firefox 或 DigiLink 的版本，保留原记录。';Evidence=@();Binding=''}
    $stamps=[ordered]@{windows=$WindowsStamp;firefox=$FirefoxStamp;client=$ClientStamp;core=$CoreStamp}
    $labels=@{windows='Windows';firefox='Firefox';client='DigiLink';core='DigiLink 核心'}
    foreach($value in $stamps.Values){if($value -cnotmatch '\A[0-9a-f]{64}\z'){return $result}}
    $result.Binding=Get-ClaudeContextHash @('build-v1',$WindowsStamp,$FirefoxStamp,$ClientStamp,$CoreStamp)
    if($ReadOnly){
        $result.Status='info'
        $result.Summary='本次使用另选的配置，不更新本机的版本记录。'
        return $result
    }
    $mutex=$null;$held=$false
    try{
        $mutex=[Threading.Mutex]::new($false,'Local\ClaudeSafeVersionBaseline')
        try{$held=$mutex.WaitOne(1500)}catch [Threading.AbandonedMutexException]{$held=$true}
        if(-not $held){throw 'Busy'}
        $path=Get-ClaudeAuditPath 'update-baseline.json'
        $old=Read-ClaudeBoundRecord $path
        $now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
        $write=$null -eq $old
        if($null -ne $old -and (($old.schema -isnot [int] -and $old.schema -isnot [long]) -or $old.schema -ne 1)){throw 'Unknown record'}
        $recent=@();$changed=@{}
        foreach($name in $stamps.Keys){
            $at=0
            if($null -ne $old){
                $at=$old.changed.$name
                if($old.stamps.$name -isnot [string] -or $old.stamps.$name -cnotmatch '\A[0-9a-f]{64}\z' -or
                    ($at -isnot [long] -and $at -isnot [int]) -or $at -lt 0 -or $at -gt $now){throw 'Bad record'}
                if($old.stamps.$name -cne $stamps[$name]){$at=$now;$write=$true}
                if($at -gt ($now-86400)){$recent+=$labels[$name]}
            }
            $changed[$name]=$at
        }
        if($write){Write-ClaudePrivateState $path @{schema=1;stamps=$stamps;changed=$changed}}
        $result.Status='info'
        $result.Summary=if($recent.Count){'近 24 小时有变化，请复查断线保护。涉及 '+($recent -join '、')}
            elseif($null -eq $old){'首次记录 Windows、Firefox 和 DigiLink 版本，供以后对比。'}
            else{'与上次记录相比，Windows、Firefox 和 DigiLink 未见版本或程序文件变化。'}
        $result.Evidence=@('只比较本机系统版本和程序文件信息，不检查网上的最新版。')
    }catch{
        $result.Summary='本机版本记录无法读写，未能比较历史变化。'
    }finally{
        if($held){$mutex.ReleaseMutex()}
        if($mutex){$mutex.Dispose()}
    }
    return $result
}
