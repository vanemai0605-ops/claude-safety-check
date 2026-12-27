#Requires -Version 5.1
# Read local settings only. Do not resolve names, load PAC files or log their contents.
function Get-ClaudeLocationAudit {
    $base='SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location'
    $keys=[ordered]@{'设备总开关'="HKLM:\$base";'当前用户'="HKCU:\$base";'桌面应用'="HKCU:\$base\NonPackaged"}
    $labels=@{Deny='关闭';Allow='允许';Prompt='询问';Unknown='未能确认'}
    $states=@()
    $evidence=@()
    foreach ($name in $keys.Keys) {
        $state='Unknown'
        try {
            $value=(Get-ItemProperty -LiteralPath $keys[$name] -Name Value -ErrorAction Stop).Value
            if ($value -is [string] -and $value -in 'Allow','Deny','Prompt') {$state=$value}
        } catch {}
        $states+=$state
        $evidence+="$name · $($labels[$state])"
    }
    $status='unknown'
    $summary='定位开关未能完整核对，请按需查看 Windows 定位设置。'
    if ($states[0] -eq 'Deny') {
        $status='pass'
        $summary=if ('Allow' -in $states[1..2]) {'设备定位已关闭，下级仍保留允许设置。'} else {'设备定位总开关已关闭。'}
    } elseif ($states[0] -eq 'Allow' -and 'Unknown' -notin $states -and 'Prompt' -notin $states) {
        $status='review'
        $summary='设备定位已开启，请按使用需要核对用户和桌面应用权限。'
    }
    $evidence+='只读取权限开关，无法判断应用是否调用过定位。'
    return [pscustomobject]@{Status=$status;Summary=$summary;Evidence=$evidence}
}

function Read-ClaudeProxyVariables([string]$Scope) {
    # Read only four named values and distinguish a missing key from an empty value.
    if ($Scope -eq 'User') {$key=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment')}
    elseif ($Scope -eq 'Machine') {$key=[Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment')}
    else {throw 'Unknown scope'}
    if (-not $key) {throw 'Unavailable variable scope'}
    try {
        $row=@{}
        foreach ($name in 'HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY') {
            $row[$name]=$key.GetValue($name,$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        }
        return $row
    } finally {$key.Dispose()}
}

function Read-ClaudeWinHttpStatus([string]$Text) {
    # Match whole lines, never infer "direct" from a missing or unrecognized header.
    if (-not $Text -or $Text.Length -gt 65536) {return}
    $lines=@($Text -split '\r?\n' | ForEach-Object {$_.Trim()} | Where-Object {$_})
    if ($lines.Count -and $lines[0] -match '^(Current WinHTTP proxy settings|当前的?\s*WinHTTP\s*代理(?:服务器)?设置)\s*[:：]$') {
        $lines=@($lines | Select-Object -Skip 1)
    }
    if ($lines.Count -eq 1 -and $lines[0] -match '^(Direct(?: access\s*\(no proxy server\))?|直接访问\s*[(（](?:没有|无)代理服务器[)）])[。. ]*$') {
        return @{Direct=$true;Server='';Exceptions=''}
    }
    if ($lines.Count -ne 2 -or $lines[0] -notmatch '^(?:Proxy Server(?:\(s\))?|代理服务器)\s*[:：]\s*(.+)$') {return}
    $server=$Matches[1]
    if ($lines[1] -notmatch '^(?:Bypass List|绕过列表)\s*[:：]\s*(.+)$') {return}
    $exceptions=$Matches[1]
    if ($exceptions -match '^[(（](?:none|无)[)）]$') {$exceptions=''}
    return @{Direct=$false;Server=$server;Exceptions=$exceptions}
}

function Test-ClaudeProxyEndpoint([string]$Text,[int]$Port,[switch]$ProtocolList) {
    # Compare literal endpoints only. Hostnames, credentials and protocol
    # changes call for review. Do not look up "localhost" or other names.
    if (-not $Text -or $Port -lt 1 -or $Port -gt 65535) {return $false}
    $target="(?:http://)?127\.0\.0\.1:$Port/?"
    if ($Text.Trim() -match "\A$target\z") {return $true}
    if (-not $ProtocolList) {return $false}
    $seen=@{}
    foreach ($part in $Text.Trim().TrimEnd(';').Split(';')) {
        if ($part.Trim() -notmatch "\A(http|https)\s*=\s*$target\z") {return $false}
        if ($seen.ContainsKey($Matches[1])) {return $false}
        $seen[$Matches[1]]=$true
    }
    return ($seen.Count -eq 2)
}

function Get-ClaudeExceptionCounts([string]$Text,[switch]$EnvironmentList) {
    $row=@{Count=0;Review=0;Wide172=$false}
    if (-not $Text) {return $row}
    foreach ($raw in ($Text -split '[;,]')) {
        $v=$raw.Trim()
        if (-not $v) {continue}
        $row.Count++
        if ($v -match '^(localhost|::1|\[::1\]|127\.0\.0\.1)$') {continue}
        if (-not $EnvironmentList -and $v -eq '<local>') {continue}
        # Keep a small, anchored list. In particular 172.2* also matches
        # addresses outside 172.16.0.0/12, unlike 172.20.* through 172.29.*.
        if ($v -match '^(127|10|192\.168|172\.(1[6-9]|2[0-9]|3[01]))\.\*$') {continue}
        if ($v -match '^(?:127|10|192\.168|172\.(?:1[6-9]|2[0-9]|3[01]))(?:\.\d{1,3}){2,3}$') {
            $address=$null
            if ([ipaddress]::TryParse($v,[ref]$address) -and $address.ToString() -ceq $v) {continue}
        }
        if ($v -eq '172.2*') {$row.Wide172=$true}
        $row.Review++
    }
    return $row
}

function Get-ClaudeProxyAudit {
    param($Settings,[string]$WinHttp,[int]$Port,$Variables)
    $layers=@()
    $bypass=@()
    $conflicts=@()
    $unknown=$false
    $missingLists=$false
    $reviewCount=0
    $wide172=$false
    $parts=@('proxy-audit-v1',$Port)
    $portValid=$Port -gt 0 -and $Port -le 65535
    if ($portValid) {$layers+="专用 Firefox · 本机端口 $Port"}
    else {$layers+='专用 Firefox · 端口未知';$unknown=$true}

    $windows='未能读取'
    $pac='未能读取'
    $lists=[ordered]@{}
    $enabled=$false
    if ($null -ne $Settings) {
        $valid=$true
        foreach ($name in 'ProxyServer','AutoConfigURL','ProxyOverride') {
            $value=$Settings.$name
            if ($null -ne $value -and ($value -isnot [string] -or $value.Length -gt 65536)) {$valid=$false}
        }
        if ($valid -and $Settings.ProxyEnable -isnot [array] -and [string]$Settings.ProxyEnable -in '0','1') {
            $enabled=[string]$Settings.ProxyEnable -eq '1'
            $parts+=@($Settings.ProxyEnable,$Settings.ProxyServer,$Settings.AutoConfigURL,$Settings.ProxyOverride)
            $pac='未配置'
            if ($Settings.AutoConfigURL) {$pac='已配置，未加载脚本';$conflicts+='PAC'}
            if (-not $enabled) {$windows='未启用'}
            elseif (-not $Settings.ProxyServer) {$windows='已启用但缺少服务器';$unknown=$true}
            elseif (-not $portValid) {$windows='已启用，无法比较端口'}
            elseif (Test-ClaudeProxyEndpoint $Settings.ProxyServer $Port -ProtocolList) {$windows='与专用端口一致'}
            else {$windows='与专用代理不同或格式需核对';$conflicts+='Windows 手动代理'}
            $lists['Windows']=$Settings.ProxyOverride
        } else {$unknown=$true;$missingLists=$true}
    } else {$unknown=$true;$missingLists=$true}
    $layers+="Windows 手动代理 · $windows"
    $layers+="自动配置脚本 PAC · $pac"

    $wh=Read-ClaudeWinHttpStatus $WinHttp
    if (-not $wh) {
        $layers+='WinHTTP · 无法识别设置'
        $unknown=$true
        $missingLists=$true
    } else {
        $parts+=@($wh.Direct,$wh.Server,$wh.Exceptions)
        if ($wh.Direct) {$layers+='WinHTTP · 默认直连，仅作记录'}
        elseif (-not $portValid) {$layers+='WinHTTP · 已配置，无法比较端口'}
        elseif (Test-ClaudeProxyEndpoint $wh.Server $Port -ProtocolList) {$layers+='WinHTTP · 与专用端口一致'}
        else {$layers+='WinHTTP · 代理与专用配置不同或格式需核对';$conflicts+='WinHTTP'}
        $lists['WinHTTP']=$wh.Exceptions
    }

    $scopes=[ordered]@{Process='进程';User='用户';Machine='机器'}
    foreach ($scope in $scopes.Keys) {
        $label=$scopes[$scope]
        try {
            $vars=if ($scope -eq 'Process') {$Variables} else {Read-ClaudeProxyVariables $scope}
            if ($vars -isnot [Collections.IDictionary]) {throw 'Missing scope'}
            $count=0
            $different=$false
            foreach ($name in 'HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY') {
                $value=$vars[$name]
                if ($null -ne $value -and ($value -isnot [string] -or $value.Length -gt 65536)) {throw 'Malformed setting'}
                $parts+=@($scope,$name,$value)
                if ($name -eq 'NO_PROXY') {$lists["$label NO_PROXY"]=$value;continue}
                if (-not $value) {continue}
                $count++
                if ($portValid -and -not (Test-ClaudeProxyEndpoint $value $Port)) {$different=$true}
            }
            $layers+="$label 环境变量 · 代理 $count 项"
            if ($different) {$conflicts+="$label 环境变量"}
        } catch {
            $unknown=$true
            $missingLists=$true
            $layers+="$label 环境变量 · 未能读取"
        }
    }
    foreach ($name in $lists.Keys) {
        $row=Get-ClaudeExceptionCounts $lists[$name] -EnvironmentList:($name -like '*NO_PROXY')
        $text="$name 例外 $($row.Count) 条"
        if ($name -eq 'Windows' -and -not $enabled) {
            $bypass+="$text（手动代理未启用）"
            continue
        }
        if ($row.Count -or $name -eq 'Windows') {$bypass+="$text · 待核对 $($row.Review) 条"}
        $reviewCount+=$row.Review
        $wide172=$wide172 -or $row.Wide172
    }
    if ($wide172) {$bypass+='172.2* 还会匹配私网范围以外的地址，请核对。'}
    if ($missingLists) {$bypass+='部分代理例外清单未能读取。'}
    $bypass+='只检查已列出的例外，未解析自动脚本。无法据此判断实际流量。'
    $layerStatus=if ($conflicts.Count) {'review'} elseif ($unknown) {'unknown'} else {'pass'}
    $layerSummary=if ($conflicts.Count) {'请核对以下代理来源的设置。'} elseif ($unknown) {'部分代理来源或端口无法核对。'} else {'已读取五层代理设置，未发现明显冲突。'}
    if ($conflicts.Count) {$layers+=('需复核 · '+($conflicts -join '、'))}
    $listStatus=if ($reviewCount) {'review'} elseif ($missingLists) {'unknown'} else {'pass'}
    $listSummary=if ($reviewCount) {"$reviewCount 条代理例外范围较宽或需要核对。"} elseif ($missingLists) {'代理例外清单不完整。'} else {'未见超出常用本机与内网范围的显式例外。'}
    $binding=''
    if (-not $unknown -and -not $missingLists) {
        try {$binding=Get-ClaudeContextHash -Parts $parts} catch {$binding=''}
    }
    return [pscustomobject]@{
        Layers=[pscustomobject]@{Status=$layerStatus;Summary=$layerSummary;Evidence=$layers}
        Bypass=[pscustomobject]@{Status=$listStatus;Summary=$listSummary;Evidence=$bypass}
        Binding=$binding
    }
}
