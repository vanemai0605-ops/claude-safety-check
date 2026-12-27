#Requires -Version 5.1
# All three checks are local. Never enable a service, set time or contact an NTP server.
function Get-ClaudeFirewallState {
    $service='未知'
    $incomplete=$false
    $disabled=$false
    try {
        $rows=@(Get-Service -Name MpsSvc -ErrorAction Stop)
        if ($rows.Count -eq 1 -and $rows[0].Name -eq 'MpsSvc') {
            switch ([string]$rows[0].Status) {
                'Running' {$service='运行中'}
                'Stopped' {$service='已停止'; $disabled=$true}
                'Paused'  {$service='已暂停'; $disabled=$true}
            }
        }
    } catch {}
    if ($service -eq '未知') {$incomplete=$true}
    $evidence=@("防火墙服务 $service")
    $profiles=@()
    try {$profiles=@(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)} catch {}
    if ($profiles.Count -ne 3) {$incomplete=$true}
    $names=[ordered]@{Domain='域';Private='专用';Public='公用'}
    foreach ($key in $names.Keys) {
        $state='未知'
        $rows=@($profiles | Where-Object {$_.Name -eq $key})
        if ($rows.Count -eq 1) {
            switch ([string]$rows[0].Enabled) {
                'True'  {$state='启用'}
                'False' {$state='关闭'; $disabled=$true}
            }
        }
        if ($state -eq '未知') {$incomplete=$true}
        $evidence+="$($names[$key])网络 $state"
    }
    if ($disabled) {return @{Status='risk';Summary='Windows 防火墙服务或部分网络配置未启用。';Evidence=$evidence}}
    if ($incomplete) {return @{Status='unknown';Summary='无法确认防火墙服务和三类网络的有效状态。';Evidence=$evidence}}
    return @{Status='pass';Summary='Windows 防火墙运行中，域、专用和公用网络均已启用。';Evidence=$evidence}
}

function Read-ClaudeLocalStatus {
    param([ValidateSet('time','proxy')][string]$Kind)
    # Explicit system binary, local status only. Use fixed arguments and a bounded wait.
    $p=[Diagnostics.Process]::new()
    $buffer=[IO.MemoryStream]::new()
    try {
        $binary=if($Kind -eq 'time'){'w32tm.exe'}else{'netsh.exe'}
        $p.StartInfo.FileName=Join-Path ([Environment]::SystemDirectory) $binary
        $p.StartInfo.Arguments=if($Kind -eq 'time'){'/query /status /verbose'}else{'winhttp show proxy'}
        $p.StartInfo.UseShellExecute=$false
        $p.StartInfo.CreateNoWindow=$true
        $p.StartInfo.RedirectStandardOutput=$true
        $p.StartInfo.RedirectStandardError=$true
        if (-not $p.Start()) {return}
        $outTask=$p.StandardOutput.BaseStream.CopyToAsync($buffer)
        $errTask=$p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit(4000)) {
            try {$p.Kill()} catch {}
            return
        }
        if ($p.ExitCode -ne 0 -or -not $outTask.Wait(1000) -or -not $errTask.Wait(1000) -or
            $errTask.Result -or $buffer.Length -gt 16384 -or $buffer.Length -lt 16) {return}
        # A hidden Windows PowerShell can use the system OEM page even if the
        # parent collector's stdout is UTF-8. Never echo or log the raw output.
        $bytes=$buffer.ToArray()
        $ui=[Globalization.CultureInfo]::CurrentUICulture.TextInfo
        foreach ($page in @(65001,$ui.OEMCodePage,$ui.ANSICodePage,1200) | Select-Object -Unique) {
            try {
                $encoding=[Text.Encoding]::GetEncoding($page,[Text.EncoderFallback]::ExceptionFallback,[Text.DecoderFallback]::ExceptionFallback)
                $text=$encoding.GetString($bytes).TrimStart([char]0xfeff)
                if ($Kind -eq 'proxy'){
                    if (Read-ClaudeWinHttpStatus $text){return $text.Trim()}
                    continue
                }
                if ($text -match '(?im)^\s*(Leap Indicator|Leap 指示符|闰秒指示符|閏秒指示器)\s*[:：]') {return $text}
            } catch {}
        }
    } finally {
        $buffer.Dispose()
        $p.Dispose()
    }
}

function Get-ClaudeTimeStatusText {return Read-ClaudeLocalStatus -Kind time}

function Get-ClaudeClockState {
    $unknown=@{Status='unknown';Summary='未读到可核对的本机校时记录。';Evidence=@('只查询 Windows 时间服务，不访问时间服务器')}
    try {
        $text=Get-ClaudeTimeStatusText
        if ($text -isnot [string] -or $text.Length -gt 16384) {
            if(-not $text -and (Get-Service -Name W32Time -ErrorAction Stop).Status -eq 'Stopped'){
                $unknown.Summary='Windows 时间服务当前未运行，无法确认最近校时结果。'
            }
            return $unknown
        }
        $fields=@{}
        foreach ($line in ($text -split '\r?\n')) {
            if ($line -notmatch '^\s*([^:：]+?)\s*[:：]\s*(.*)$') {continue}
            $label=$Matches[1]; $value=$Matches[2].Trim()
            $key=switch -Regex ($label) {
                '^(Leap Indicator|Leap 指示符|闰秒指示符|閏秒指示器)$' {'leap'}
                '^(Stratum|层次|层级|階層)$' {'stratum'}
                '^(Last Successful Sync Time|上次成功同步时间|上次成功同步時間)$' {'last'}
                '^(Source|源|來源)$' {'source'}
                '^(Last Sync Error|上次同步错误|上次同步錯誤)$' {'error'}
            }
            if (-not $key) {continue}
            if ($fields.ContainsKey($key) -or -not $value) {return $unknown}
            $fields[$key]=$value
        }
        if ($fields.leap -notmatch '^([0-3])(?:\s*\([^()]*\))?$') {return $unknown}
        $leap=[int]$Matches[1]
        if ($leap -eq 3) {return @{Status='review';Summary='Windows 时间服务报告当前未同步。';Evidence=@('本机同步标志为 3')}}
        if ($fields.stratum -notmatch '^([0-9]{1,2})(?:\s*\(.*\))?$') {return $unknown}
        $level=[int]$Matches[1]
        if (-not $fields.source -or $fields.error -notmatch '^(0x[0-9a-f]{1,8}|[0-9]{1,10})(?:\s+.*)?$') {return $unknown}
        if ($Matches[1] -notmatch '^(?:0x)?0+$') {
            return @{Status='review';Summary='Windows 时间服务报告上次同步出错。';Evidence=@('请在日期和时间设置中核对同步状态')}
        }
        if ($level -lt 1 -or $level -gt 15 -or $fields.source -match 'CMOS|Free.running|Local Clock|本地时钟|本機時鐘|^LOCL$|^Local$') {
            return @{Status='review';Summary='校时来源为本机时钟或同步层级异常。';Evidence=@('请核对时间服务状态')}
        }
        if ($fields.source -notmatch '[a-z0-9]' -or $fields.source -match '^(None|Unknown|Unspecified|N/A)$' -or
            $fields.last -notmatch '\d{4}' -or $fields.last -notmatch '\d{1,2}:\d{2}') {return $unknown}
        $date=[datetime]::MinValue
        $culture=[Globalization.CultureInfo]::CurrentCulture
        if (-not [datetime]::TryParse($fields.last,$culture,[Globalization.DateTimeStyles]::NoCurrentDateDefault,[ref]$date) -or
            $date.Kind -ne [DateTimeKind]::Unspecified -or [TimeZoneInfo]::Local.IsInvalidTime($date) -or
            [TimeZoneInfo]::Local.IsAmbiguousTime($date)) {return $unknown}
        $age=[datetime]::UtcNow-$date.ToUniversalTime()
        $evidence=@('上次成功同步 '+$date.ToString('yyyy-MM-dd HH:mm:ss',[Globalization.CultureInfo]::InvariantCulture))
        if ($age.TotalSeconds -lt 0) {return @{Status='review';Summary='上次同步时间晚于当前系统时间。';Evidence=$evidence}}
        if ($age.TotalDays -gt 7) {return @{Status='review';Summary='上次成功校时已超过 7 天，请复核。';Evidence=$evidence}}
        return @{Status='pass';Summary='近 7 天有成功校时记录，未测量当前时间偏差。';Evidence=$evidence}
    } catch {return $unknown}
}

function Get-ClaudeUpdateProtection {
    param([string]$FirefoxPath,$Checks)
    # Require unique, automated results from this collector run. Neither
    # checkboxes nor old reports can attest to an updated installation.
    $required=[ordered]@{
        'default-browser'='启动入口'; 'firefox-profile'='专用目录'; 'webrtc'='WebRTC'
        'firefox-proxy-guard'='代理'; 'firefox-dns-guard'='DNS'
        'firefox-location'='定位'; 'firefox-devices'='设备权限'
        'windows-firewall'='系统防火墙'; 'firewall-coverage'='程序规则'
    }
    $missing=@()
    $failures=@()
    $evidence=@()
    $risk=$false
    foreach ($id in $required.Keys) {
        $matchesFound=@($Checks | Where-Object {$_.id -eq $id})
        if ($matchesFound.Count -ne 1 -or $matchesFound[0].automated -isnot [bool] -or -not $matchesFound[0].automated) {
            $missing+=$required[$id]
            continue
        }
        switch ([string]$matchesFound[0].status) {
            'pass' {}
            'risk' {$risk=$true; $failures+=$required[$id]}
            'review' {$failures+=$required[$id]}
            default {$missing+=$required[$id]}
        }
    }
    if (-not $FirefoxPath) {$missing+='程序路径'}
    else {
        try {
            $paths=@(Resolve-ProxyOnlyProgram -Path $FirefoxPath)
            if (-not $paths.Count -or $paths[0] -ne $FirefoxPath -or [IO.Path]::GetFileName($FirefoxPath) -ne 'firefox.exe') {
                throw 'Invalid executable'
            }
            # Bind the current file to the launcher, using its offline Mozilla
            # signature verification. Never include the user's path in evidence.
            $entry=Get-ClaudeFirefoxShortcutStatus -FirefoxPath $FirefoxPath
            if ($entry.Valid -ne $true -or $entry.FirefoxPath -ne $FirefoxPath) {$failures+='入口路径或签名'}
            else {
                $version=Get-ClaudeFirefoxFileVersion $FirefoxPath
                if ($version -isnot [string] -or $version -notmatch '\A[0-9]{1,5}(\.[0-9]{1,5}){1,3}\z') {$missing+='当前版本'}
                else {$evidence+="Firefox $version · 已核对入口路径和 Mozilla 签名"}
            }
        } catch {$missing+='当前程序或版本'}
    }
    if ($failures.Count) {$evidence+=('需复核 '+($failures -join '、'))}
    if ($missing.Count) {$evidence+=('未确认 '+($missing -join '、'))}
    if ($failures.Count) {
        $status=if ($risk) {'risk'} else {'review'}
        return @{Status=$status;Summary='当前 Firefox 保护有项目需复核。';Evidence=$evidence}
    }
    if ($missing.Count) {return @{Status='unknown';Summary='当前 Firefox 保护证据不完整。';Evidence=$evidence}}
    return @{Status='pass';Summary='当前 Firefox 的入口、专用配置和防火墙检查通过。';Evidence=$evidence}
}

function Get-ClaudeFirefoxFileVersion([string]$Path) {
    return [Diagnostics.FileVersionInfo]::GetVersionInfo($Path).FileVersion
}
