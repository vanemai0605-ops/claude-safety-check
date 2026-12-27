# An optional, fixed-destination HTTPS probe. Dot-sourcing is offline.
# Never print the trace, user agent, IP, proxy error or raw server response.
function Test-ClaudeRegionCode([string]$Code){
    if($Code -cnotmatch '\A[A-Z]{2}\z' -or $Code -in 'XX','ZZ','EU','UN'){return $false}
    try{return [Globalization.RegionInfo]::new($Code).TwoLetterISORegionName -ceq $Code}catch{return $false}
}

function ConvertFrom-ClaudeEgressTrace {
    param([string]$Text,[string]$ExpectedCountry,[hashtable]$Observation)
    $result=[pscustomobject]@{Status='unknown';Country='';Family=''}
    if(-not $Text -or $Text.Length -gt 8192 -or $Text -match '[^\x20-\x7e\r\n]'){return $result}
    $fields=@{}
    foreach($line in ($Text -split '\r?\n')){
        if($line -eq ''){continue}
        if($line -cnotmatch '\A([a-z0-9_-]+)=(.*)\z'){return $result}
        $name=$Matches[1];$value=$Matches[2]
        if($fields.ContainsKey($name)){return $result}
        $fields[$name]=$value
    }
    if($fields.h -cne 'www.cloudflare.com' -or -not (Test-ClaudeRegionCode $fields.loc)){return $result}
    $address=$null
    if($fields.ip -notmatch '\A[a-f0-9:.]+\z' -or -not [ipaddress]::TryParse($fields.ip,[ref]$address)){return $result}
    $b=$address.GetAddressBytes()
    # Reject non-public/special ranges and non-canonical IPv4 spellings.
    if($b.Length -eq 4){
        if($address.ToString() -cne $fields.ip -or $b[0] -in 0,10,127 -or $b[0] -ge 224 -or
           ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) -or
           ($b[0] -eq 169 -and $b[1] -eq 254) -or
           ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or
           $fields.ip -match '^(192\.(0\.(0|2)|88\.99|168)|198\.(18|19|51\.100)|203\.0\.113)\.'){return $result}
        $result.Family='IPv4'
    }else{
        if($b[0] -lt 32 -or $b[0] -gt 63 -or $fields.ip.Contains('.') -or
           ($b[0] -eq 32 -and ($b[1] -eq 2 -or ($b[1] -eq 1 -and ($b[2] -lt 2 -or ($b[2] -eq 13 -and $b[3] -eq 184))))) -or
           ($b[0] -eq 63 -and $b[1] -eq 255 -and ($b[2] -band 240) -eq 0)){return $result}
        $result.Family='IPv6'
    }
    $result.Country=$fields.loc
    if($null -ne $Observation){
        $digest=[Security.Cryptography.SHA256]::Create()
        try{$Observation.fingerprint=([BitConverter]::ToString($digest.ComputeHash($b))).Replace('-','').ToLowerInvariant()}finally{$digest.Dispose()}
        $Observation.country=$result.Country
        $Observation.family=if($b.Length -eq 4){4}else{6}
    }
    if(Test-ClaudeRegionCode $ExpectedCountry){
        $result.Status=if($result.Country -ceq $ExpectedCountry){'pass'}else{'review'}
    }
    return $result
}

function Test-ClaudeEgressListener([int]$Port,[int]$OwnerId){
    $entry=Get-ClaudeFirefoxShortcutStatus
    if(-not $entry.Valid){return $false}
    $listener=Get-ClaudeProxyListener -Port $Port -DigiLinkPath $entry.DigiLinkPath
    return $listener.Status -eq 'pass' -and $listener.ProcessId -eq $OwnerId
}

function Read-ClaudeEgressTrace {
    param([Parameter(Mandatory)][ValidateRange(1,65535)][int]$Port)
    Add-Type -AssemblyName System.Net.Http
    $uri=[uri]'https://www.cloudflare.com/cdn-cgi/trace'
    $local=[uri]"http://127.0.0.1:$Port"
    $proxy=[Net.WebProxy]::new($local,$false)
    $proxy.Credentials=$null
    if($proxy.IsBypassed($uri) -or $proxy.GetProxy($uri) -ne $local){throw 'Unexpected route'}
    $handler=[Net.Http.HttpClientHandler]::new()
    $client=$null;$response=$null
    try{
        $handler.UseProxy=$true
        $handler.Proxy=$proxy
        $handler.UseCookies=$false
        $handler.UseDefaultCredentials=$false
        $handler.AllowAutoRedirect=$false
        $client=[Net.Http.HttpClient]::new($handler)
        $client.Timeout=[TimeSpan]::FromSeconds(10)
        $client.MaxResponseContentBufferSize=8192
        $client.DefaultRequestHeaders.Add('Cache-Control','no-cache, no-store')
        $response=$client.GetAsync($uri).GetAwaiter().GetResult()
        if([int]$response.StatusCode -ne 200 -or $response.RequestMessage.RequestUri -ne $uri -or
           $response.Content.Headers.ContentType.MediaType -ne 'text/plain'){throw 'Unexpected response'}
        return $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
    }finally{
        if($response){$response.Dispose()}
        if($client){$client.Dispose()}else{$handler.Dispose()}
    }
}

function Reset-ClaudeListenerProof($Checks){
    foreach($row in $Checks){
        if($row.id -eq 'proxy-listener' -and $row.status -eq 'pass'){
            $row.status='review'
            $row.summary='检测期间代理监听未通过复核，请检查 DigiLink。'
        }
        if($row.id -in 'public-egress','upstream-loss-test','kill-switch','dns-disconnect-test' -and
           $row.PSObject.Properties['confirmationKey']){
            $row.confirmationKey=''
            if($row.status -notin 'risk','review','na'){
                $row.status='unknown'
                $row.summary='代理监听发生变化，请恢复 DigiLink 后重新核对。'
            }
        }
    }
}

function Invoke-ClaudePublicEgress {
    param($Report,[string]$ExpectedCountry,[hashtable]$Observation)
    $row=@($Report.checks|Where-Object id -eq 'public-egress')
    if($row.Count -ne 1){throw 'Missing public-egress item'}
    $item=$row[0]
    $item.automated=$true;$item.source='egress';$item.evidence=@()
    $item.status='unknown'
    $item.summary='本轮未联网。请先核对专用入口、网络环境、DigiLink 监听及 Firefox 防火墙。'
    $item.remediation='仅核对本次代理请求的地区。切换节点或模式后请重查。'
    if($ExpectedCountry -and -not (Test-ClaudeRegionCode $ExpectedCountry)){
        $item.summary='预期地区代码无效，未联网。';return
    }
    if($Report.proxyPort -notmatch '\A[1-9]\d{0,4}\z' -or [long]$Report.proxyPort -gt 65535 -or
       $Report.listenerPid -notmatch '\A[1-9]\d{0,9}\z' -or [long]$Report.listenerPid -gt [int]::MaxValue -or
       $item.confirmationKey -cnotmatch '\A[0-9a-f]{64}\z'){return}
    foreach($id in 'default-browser','firefox-profile','firefox-proxy-guard','firefox-dns-guard','proxy-listener','firewall-coverage'){
        $match=@($Report.checks|Where-Object id -eq $id)
        if($match.Count -ne 1 -or $match[0].status -ne 'pass' -or $match[0].automated -isnot [bool] -or -not $match[0].automated){return}
    }
    # The probe pins its own loopback proxy. System routing differences still
    # need review, but cannot redirect this request. Any risk remains blocking.
    if(@($Report.checks|Where-Object {$_.category -eq '网络链路' -and ($_.status -eq 'risk' -or
        ($_.status -eq 'review' -and $_.id -notin 'proxy-layers','proxy-bypass','ipv6-local'))}).Count){return}
    $held=$false;$mutex=$null
    try{
        $mutex=[Threading.Mutex]::new($false,'Local\ClaudeSafeDisconnectProbe')
        try{$held=$mutex.WaitOne(0)}catch [Threading.AbandonedMutexException]{$held=$true}
        if(-not $held){$item.summary='断线实测或出口查询正在运行，本轮跳过。';return}
        if(-not (Test-ClaudeEgressListener -Port $Report.proxyPort -OwnerId $Report.listenerPid)){
            Reset-ClaudeListenerProof $Report.checks
            return
        }
        $item.summary='未能通过 DigiLink 取得有效结果。请检查连接后重试。'
        $reading=@{}
        try{
            $value=ConvertFrom-ClaudeEgressTrace -Text (Read-ClaudeEgressTrace -Port $Report.proxyPort) -ExpectedCountry $ExpectedCountry -Observation $reading
        }finally{
            $stillBound=Test-ClaudeEgressListener -Port $Report.proxyPort -OwnerId $Report.listenerPid
            if(-not $stillBound){Reset-ClaudeListenerProof $Report.checks}
        }
        if(-not $stillBound){return}
        if(-not $value.Country){return}
        if($null -ne $Observation){$Observation.cloudflare=$reading}
        $where=[Globalization.RegionInfo]::new($value.Country).DisplayName
        $item.summary=switch($value.Status){
            'pass' {"出口地区匹配 · $where ($($value.Country)) · $($value.Family)"}
            'review' {"出口地区待核对 · 实测 $where ($($value.Country)) · $($value.Family)，预期 $ExpectedCountry。"}
            default {"实测 $where ($($value.Country)) · $($value.Family)。未设置预期地区。"}
        }
        $item.evidence=@("Cloudflare · $(Get-Date -Format 'HH:mm:ss') · 仅代表这次代理请求，不能证明 Claude 网页的实际线路。")
        $item.status=$value.Status
    }catch{
        $item.status='unknown';$item.evidence=@()
    }finally{
        if($held){$mutex.ReleaseMutex()}
        if($mutex){$mutex.Dispose()}
    }
}
