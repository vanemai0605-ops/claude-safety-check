[CmdletBinding()]
param(
    [string]$OutputPath,
    [string]$ConfigPath,
    [switch]$Json,
    [switch]$ChatOnly,
    [switch]$CheckEgress,
    [switch]$CheckBrowserNetwork,
    [ValidatePattern('^[A-Za-z]{2}$')][string]$ExpectedCountry
)
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'FirefoxGuard.ps1')
. (Join-Path $PSScriptRoot 'ProxyOnly.Common.ps1')
. (Join-Path $PSScriptRoot 'Collector.Common.ps1')
. (Join-Path $PSScriptRoot 'ClaudeSafetyState.ps1')
. (Join-Path $PSScriptRoot 'DisconnectEvidence.ps1')
. (Join-Path $PSScriptRoot 'DevicePreset.ps1')
. (Join-Path $PSScriptRoot 'EnvironmentAudit.ps1')
. (Join-Path $PSScriptRoot 'FirefoxAudit.ps1')
. (Join-Path $PSScriptRoot 'PublicEgress.ps1')
. (Join-Path $PSScriptRoot 'BrowserNetwork.ps1')
. (Join-Path $PSScriptRoot 'Recheck.ps1')
. (Join-Path $PSScriptRoot 'LinkAudit.ps1')
. (Join-Path $PSScriptRoot 'ProxyAudit.ps1')
. (Join-Path $PSScriptRoot 'ClaudeSafeWatch.ps1')
. (Join-Path $PSScriptRoot 'ClaudeSafeTarget.ps1')

function Add-Check {
    param([string]$Id,[string]$Category,[string]$Title,[string]$Status,[string]$Summary,[object[]]$Evidence,[string]$Remediation,[bool]$Automated=$true,[bool]$Blocking=$false)
    if($ChatOnly -and $Id -in 'account-review','external-handler','firefox-default-profile','external-link-test',
        'claude-permissions','claude-activity','connectors','plugin-access','external-content'){
        $Status='na';$Evidence=@();$Automated=$true;$Blocking=$false
        $Summary=switch($Category){
            '账号与付款' {'仅网页聊天时跳过。首次登录、更换账号或付款方式时再核对。'}
            '浏览器隔离' {'只从「Claude 安心使用」进入。需要从邮件或其他程序打开链接时再核对。'}
            'Claude Code' {'本次不检查编程工具，也不读取工具配置和活动记录。'}
            '第三方内容' {'连接外部服务、使用插件或分享内容前再核对。'}
        }
        $Remediation='取消勾选「只用网页聊天」即可恢复完整检查。'
    }
    $script:Checks.Add([pscustomobject]@{
        id=$Id; category=$Category; title=$Title; status=$Status; summary=$Summary
        evidence=@($Evidence | Where-Object { $null -ne $_ -and "$_" -ne '' })
        remediation=$Remediation; automated=$Automated; blocking=$Blocking; confirmationKey=''
        source=if($Automated){'collector'}else{'manual'}
    })
}

$Config=$null
if($ConfigPath){
    try{
        $cfgFile=Get-Item -LiteralPath $ConfigPath -ErrorAction Stop
        if($cfgFile -isnot [IO.FileInfo] -or $cfgFile.Length -gt 65536){throw 'Size'}
        $raw=[IO.File]::ReadAllText($cfgFile.FullName)
        if(-not $raw.TrimStart().StartsWith('{')){throw 'Object expected'}
        $Config=ConvertFrom-Json -InputObject $raw -ErrorAction Stop
        if($Config.GetType().FullName -ne 'System.Management.Automation.PSCustomObject'){throw 'Root'}
        foreach($leaf in 'expected','firewall','firefox','claudeCode'){
            if($null -ne $Config.$leaf -and $Config.$leaf.GetType().FullName -ne 'System.Management.Automation.PSCustomObject'){throw 'Section'}
        }
        if($null -ne $Config.expected.timeZoneId -and ($Config.expected.timeZoneId -isnot [string] -or
           ($Config.expected.timeZoneId -and $Config.expected.timeZoneId -notin [TimeZoneInfo]::GetSystemTimeZones().Id))){throw 'Time zone'}
        foreach($list in 'appIds','executablePaths'){
            if($null -ne $Config.firewall.$list -and $Config.firewall.$list -isnot [array]){throw 'List expected'}
            foreach($value in $Config.firewall.$list){if($value -isnot [string] -or -not $value.Trim()){throw 'List item'}}
        }
        if($null -ne $Config.expected.languages -and $Config.expected.languages -isnot [array]){throw 'Languages'}
        foreach($lang in $Config.expected.languages){if($lang -isnot [string] -or $lang -notmatch '^[a-z]{2,3}(-[a-z0-9]{2,8})*$'){throw 'Language'}}
        foreach($path in @($Config.firefox.profilePath,$Config.firefox.firefoxPath)+@($Config.firewall.executablePaths)){
            if($null -ne $path -and ($path -isnot [string] -or $path -notmatch '^[a-z]:\\' -or $path -match '[*?"<>|\x00-\x1f]')){throw 'Local path expected'}
        }
        foreach($id in @($Config.firewall.appIds|Where-Object {$_})){Assert-ProxyOnlyAppId $id}
        if($null -ne $Config.claudeCode.activityLookbackDays -and
            (($Config.claudeCode.activityLookbackDays -isnot [int] -and $Config.claudeCode.activityLookbackDays -isnot [long]) -or
             [string]$Config.claudeCode.activityLookbackDays -notmatch '^[1-9]\d{0,2}$' -or [int]$Config.claudeCode.activityLookbackDays -gt 365)){throw 'Days'}
    }catch{throw '配置文件不存在、无权读取或格式错误。请依据 references/config.example.json 检查配置。'}
}
$script:Checks = [System.Collections.Generic.List[object]]::new()


Add-Check 'account-review' '账号与付款' '账号资料与付款真实性' 'unknown' '本机检查不会读取账号、付款或账单资料。' @('需人工核对；不要把敏感付款资料写入报告') '确认资料真实且付款方式受官方支持。' $false

$presetError=$false
$expectedDevice=$Config.expected
if(-not $ConfigPath){try{$expectedDevice=Read-ClaudeDevicePreset}catch{$presetError=$true}}
$device=Get-ClaudeDeviceSettings
$tz=$device.TimeZoneId
$expectedTz=$expectedDevice.timeZoneId
$tzStatus=if($expectedTz){if($tz -eq $expectedTz){'pass'}else{'risk'}}else{'info'}
$tzSummary=if($expectedTz){"当前 $tz；期望 $expectedTz"}else{"当前 $tz；未配置期望值"}
if($presetError){$tzStatus='unknown';$tzSummary='无法读取本机预设，请重新核对。'}
Add-Check 'timezone' '设备环境' '系统时区' $tzStatus $tzSummary @("TimeZoneId=$tz") '确认时区符合日常使用后，可点下方按钮保存对照值。不会修改系统时间。'

$culture=[System.Globalization.CultureInfo]::CurrentCulture.Name
$uiCulture=$device.Display
$langList=$device.Languages
$expectedLang=@($expectedDevice.languages | Where-Object {$_})
$langStatus=if($expectedLang.Count -gt 0){if(@($langList | Where-Object {$_ -notin $expectedLang}).Count -eq 0){'pass'}else{'review'}}else{'info'}
if(-not $ConfigPath -and $expectedLang.Count -and $expectedLang.Count -ne $langList.Count){$langStatus='review'}
$langSummary="Windows 显示语言 $uiCulture · 区域格式 $($device.Format)"
if(-not $expectedLang.Count){$langSummary+=' · 未设预期值'}
if($presetError){$langStatus='unknown';$langSummary='无法读取本机预设，请重新核对。'}
if(-not $langList.Count){$langStatus='unknown';$langSummary='无法核对当前用户的 Windows 显示语言和区域格式。'}
Add-Check 'language' '设备环境' '系统与界面语言' $langStatus $langSummary @($langList | ForEach-Object {"Language=$_"}) '核对系统语言、浏览器语言和键盘布局是否仍符合你的实际使用环境。'
$clock=Get-ClaudeClockState
$clockHint=if($clock.Status -eq 'pass'){'近期校时已确认，无需手动同步或更改定位设置。'}else{'打开 Windows 设置 → 时间和语言 → 日期和时间，查看上次成功同步的时间。'}
Add-Check 'clock-sync' '设备环境' 'Windows 时间同步' $clock.Status $clock.Summary $clock.Evidence $clockHint

$keyboardEvidence=@()
try{
    $preload=Get-ItemProperty -LiteralPath 'HKCU:\Keyboard Layout\Preload' -ErrorAction Stop
    $keyboardEvidence=@($preload.PSObject.Properties | Where-Object {$_.Name -match '^\d+$' -and $_.Value -is [string] -and $_.Value -match '^[0-9a-f]{8}$'} | ForEach-Object {"Layout $($_.Name)=$($_.Value)"})
}catch{}
$keyboardStatus=if($keyboardEvidence.Count){'info'}else{'unknown'}
Add-Check 'keyboard-layout' '设备环境' '键盘布局' $keyboardStatus '已尝试读取当前用户的预加载键盘布局。' $keyboardEvidence '确认旧设备或重装系统遗留的布局是否仍符合实际使用。'

$profilesIni=Join-Path $env:APPDATA 'Mozilla\Firefox\profiles.ini'
$profiles=@()
$inventoryRead=$true
try{$profiles=@(Get-ClaudeProfileInventory -Path $profilesIni)}catch{$inventoryRead=$false}
$binding=@{}
if($Config.firefox.profilePath){$binding.ProfilePath=[string]$Config.firefox.profilePath}
if($Config.firefox.firefoxPath){$binding.FirefoxPath=[string]$Config.firefox.firefoxPath}
$entry=Get-ClaudeFirefoxShortcutStatus @binding
$shortcutValid=$entry.Valid -eq $true
$claudeSafePath=if($shortcutValid){$entry.ProfilePath}elseif($binding.ProfilePath){$binding.ProfilePath}else{Join-Path $env:APPDATA 'Mozilla\Firefox\Profiles\ClaudeSafe'}
$shortcutExe=if($shortcutValid){$entry.FirefoxPath}else{$binding.FirefoxPath}
$profileValid=Test-ClaudeFirefoxProfilePath -ProfilePath $claudeSafePath
$profileStatus=if(-not $inventoryRead){'unknown'}elseif($profileValid){'pass'}else{'review'}
$profileSummary=if($profileStatus -eq 'pass'){'已核对专用目录与 Firefox 已登记的配置。'}else{'未确认是独立的 ClaudeSafe 目录。请勿覆盖普通 Firefox 配置。'}
Add-Check 'firefox-profile' '浏览器隔离' 'Firefox 专用配置' $profileStatus $profileSummary @("已登记配置数 $($profiles.Count)") '核对专用配置文件夹是否独立，重新安装前请保存工作。' $true $true
$guard=[pscustomobject]@{Readable=$false;Port=0;ProxyIssues=@();DnsIssues=@();WebRtcIssues=@();LocationIssues=@();DeviceIssues=@();StartupIssues=@()}
if($profileValid){$guard=Get-ClaudeFirefoxGuard $claudeSafePath}
$defaultStatus=if($shortcutValid){'pass'}else{'review'}
$defaultSummary=if($shortcutValid){'下次从专用入口启动时先打开 IP 检测页，确认后在同一窗口手动输入 claude.ai。'}else{$entry.Reason}
$entryAdvice=if($shortcutValid){$entry.Reason}else{'请先核对入口文件和专用目录。确需重建时，用已安装 Skill 的 Install-ClaudeFirefox.ps1 -ShortcutOnly 修复。'}
if($shortcutValid -and (-not $guard.Readable -or $guard.StartupIssues.Count)){
    $defaultStatus=if($guard.Readable){'review'}else{'unknown'}
    $defaultSummary='无法确认启动时先打开 IP 检测页，暂缓打开专用窗口。'
    $entryAdvice='检查专用主页与会话恢复设置。旧版受管配置可用 Install-ClaudeFirefox.ps1 -StartupOnly 更新。'
}
Add-Check 'default-browser' '浏览器隔离' 'Claude 专用启动入口' $defaultStatus $defaultSummary @() $entryAdvice $true $true
$links=Get-ClaudeLinkAudit -Entry $entry -ChatOnly:$ChatOnly
Add-Check 'firefox-session' '浏览器隔离' '专用窗口' $links.Running.Status $links.Running.Summary $links.Running.Evidence '在正在使用的窗口新开标签，输入 about:support，检查配置文件夹末尾是否为 ClaudeSafe。'
Add-Check 'external-handler' '浏览器隔离' '点击外部链接会打开谁' $links.Handler.Status $links.Handler.Summary $links.Handler.Evidence '可以保留默认浏览器。登录时先打开「Claude 安心使用」，避免在普通窗口继续。'
Add-Check 'firefox-default-profile' '浏览器隔离' 'Firefox 默认打开的配置' $links.DefaultProfile.Status $links.DefaultProfile.Summary $links.DefaultProfile.Evidence '默认配置和专用配置可以不同。请从桌面专用入口启动，并确认链接实际打开的位置。'
Add-Check 'firefox-language' '设备环境' 'Firefox 网页语言' $links.Languages.Status $links.Languages.Summary $links.Languages.Evidence '只读保存的网页语言。按实际使用需要核对，浏览器和 Windows 的语言可以不同。'
Add-Check 'external-link-test' '浏览器隔离' '实际打开链接的窗口' 'unknown' '先用无账号信息的本机链接试一次。邮件软件也可能用自己的浏览器。' @('这里只试普通 HTTP 链接，不能替代实际邮件或 HTTPS 验证。') '确认本机测试链接在专用 Firefox 中打开，且同一窗口的 about:support 配置目录末尾为 ClaudeSafe。' $false
$webrtcStatus=if(-not $guard.Readable){'unknown'}elseif($guard.WebRtcIssues.Count){'review'}else{'pass'}
$webrtcSummary=if($webrtcStatus -eq 'pass'){'ClaudeSafe 配置要求关闭网页 WebRTC 连接。'}else{'无法确认 ClaudeSafe 禁用了 WebRTC，或两份设置有冲突。'}
Add-Check 'webrtc' '浏览器隔离' 'Firefox WebRTC 配置' $webrtcStatus $webrtcSummary $guard.WebRtcIssues '用专用火狐打开随附的 assets/firefox/check.html，在当前窗口检查网页能否使用 WebRTC。'
$auditPath=if($profileValid){$claudeSafePath}else{''}
$localAudit=Get-ClaudeFirefoxLocalAudit -ProfilePath $auditPath
Add-Check 'proxy-extensions' '浏览器隔离' '扩展代理权限' $localAudit.Extensions.Status $localAudit.Extensions.Summary $localAudit.Extensions.Evidence '在专用 Firefox 的扩展管理中核对代理权限，声明权限不代表已使用。'
Add-Check 'site-location' '定位权限' '网站定位授权' $localAudit.Location.Status $localAudit.Location.Summary $localAudit.Location.Evidence '只统计已保存的允许记录。请在 Firefox 设置中核对位置权限及临时授权。'
Add-Check 'webrtc-runtime' '浏览器隔离' 'WebRTC 运行检测' 'unknown' '尚未取得运行结果。' @() '只检测临时专用窗口中的网页接口，不测试真实 UDP 出口。'

$proxyPort=$guard.Port
$proxyGuardConfigured=$guard.Readable -and -not $guard.ProxyIssues.Count
$proxyGuardEvidence=if($proxyGuardConfigured){@("HTTP / HTTPS = 127.0.0.1:$proxyPort",'failover_direct=false, allow_bypass=false')}else{$guard.ProxyIssues}
$proxyGuardStatus=if($proxyGuardConfigured){'pass'}elseif($guard.Readable){'risk'}else{'unknown'}
$proxyGuardSummary=if($proxyGuardConfigured){'HTTP 与 HTTPS 已固定到同一本机端口，配置已关闭直连回退。'}elseif($guard.Readable){'代理配置缺失、存在绕过例外或保存值冲突。'}else{'无法读取完整的专用配置。'}
Add-Check 'firefox-proxy-guard' '网络链路' 'ClaudeSafe 代理配置' $proxyGuardStatus $proxyGuardSummary $proxyGuardEvidence '检查代理端口及例外列表。修改配置后完全退出专用火狐，重新打开再检查。'

$dnsGuardStatus=if(-not $guard.Readable){'unknown'}elseif(-not $proxyGuardConfigured -or $guard.DnsIssues.Count){'review'}else{'pass'}
$dnsGuardEvidence=@($guard.DnsIssues)+@($guard.ProxyIssues)
$dnsGuardSummary=switch($dnsGuardStatus){
    'pass' {
        $dnsGuardEvidence=@('network.dns.disabled=true','disablePrefetch=true, disablePrefetchFromHTTPS=true',"HTTP / HTTPS = 127.0.0.1:$proxyPort")
        '专用配置已设置关闭新的本机解析和预取。实际解析路径需要单独验证。'
    }
    'review' {'DNS 保护或代理设置不完整，或 prefs.js 与 user.js 有冲突。'}
    default {'未读到完整的 ClaudeSafe 配置，无法判断。'}
}
Add-Check 'firefox-dns-guard' '网络链路' 'DNS 断线保护配置' $dnsGuardStatus $dnsGuardSummary $dnsGuardEvidence '仅约束专用火狐。保留数字回环代理，核对 DNS 禁用及预取设置，再单独验证 DigiLink 的解析路径。'
Add-Check 'dns-disconnect-test' '网络链路' 'DNS 断线实测' 'unknown' '还没有可用的断线记录。网页打不开，也要另查 DNS 有没有发出。' @('只核对本机的测试域名，不代表代理端的解析过程。') '保存工作、关闭 Claude 后点「断线实测」，按提示操作。'
$inet=$null; $winHttp=''; $proxyVariables=@{}
try{$inet=Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction Stop}catch{}
try{$winHttp=Read-ClaudeLocalStatus -Kind proxy}catch{}
foreach($n in 'HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY'){
    $proxyVariables[$n]=[Environment]::GetEnvironmentVariable($n,'Process')
}
$proxyAudit=Get-ClaudeProxyAudit -Settings $inet -WinHttp $winHttp -Port $proxyPort -Variables $proxyVariables
Add-Check 'proxy-layers' '网络链路' '代理设置是否冲突' $proxyAudit.Layers.Status $proxyAudit.Layers.Summary $proxyAudit.Layers.Evidence '核对系统代理、自动脚本和其他程序的代理设置。专用火狐的代理另查。'
Add-Check 'proxy-bypass' '网络链路' '哪些地址可能不经过代理' $proxyAudit.Bypass.Status $proxyAudit.Bypass.Summary $proxyAudit.Bypass.Evidence '在 Windows 设置 → 网络和 Internet → 代理中核对例外。先确认是否由客户端自动维护，不要直接清空。'
$tcp=@();$tcpRead=$false
try{$tcp=@(Get-NetTCPConnection -ErrorAction Stop);$tcpRead=$true}catch{}
$listener=$null; $listenerStatus='unknown';$listenerEvidence=@()
$listenerSummary='未能同时读取启动入口、专用代理配置与 TCP 监听表。'
if($shortcutValid -and $proxyGuardConfigured -and $tcpRead){
    $listeners=@($tcp|Where-Object State -eq 'Listen')
    $listener=Get-ClaudeProxyListener -Port $proxyPort -Listeners $listeners -DigiLinkPath $entry.DigiLinkPath
    $listenerStatus=$listener.Status
    $listenerSummary=if($listenerStatus -eq 'pass'){"已核对 DigiLink 核心进程、安装路径及本机端口 $proxyPort。"}else{"端口 $proxyPort 未通过 DigiLink 进程和回环地址核对。"}
    $listenerEvidence=@("代理端口 $proxyPort")
    if($listenerStatus -eq 'pass'){$listenerEvidence+='程序 DigilinkCore.exe'}
}
Add-Check 'proxy-listener' '网络链路' 'DigiLink 监听程序' $listenerStatus $listenerSummary $listenerEvidence '启动官方客户端，核对端口和程序来源。进程路径不能证明软件发布者、上游或实际出口。' $true $true
Add-Check 'disconnect-close' '网络链路' '断线自动关窗' 'unknown' '等待核实监控状态。' @('约每秒检查本机端口和进程。端口消失、进程更换或连续 3 次连接失败时请求关窗。') '关闭时可能丢失未保存的内容。若出现保存提示，请手动处理。网络恢复后手动重开。'

$dnsRows=@(); $dnsEvidence=@()
try{
    $dnsRows=@(Get-DnsClientServerAddress -ErrorAction Stop | Where-Object {$_.ServerAddresses.Count} | Sort-Object InterfaceIndex,AddressFamily)
    $dnsEvidence=@($dnsRows | ForEach-Object {"接口 #$($_.InterfaceIndex) · $($_.AddressFamily) · $($_.ServerAddresses.Count) 个 DNS 地址"})
}catch{}
$dnsStatus=if($dnsEvidence.Count){'info'}else{'unknown'}
Add-Check 'dns' '网络链路' '系统 DNS' $dnsStatus '仅盘点网卡解析器数量。' $dnsEvidence '网卡列表不能证明域名实际由谁解析。'

$ipRows=@();$ipEvidence=@();$ipRead=$false
try{
    $ipRows=@(Get-NetIPAddress -AddressFamily IPv4,IPv6 -ErrorAction Stop | Where-Object {$_.AddressState -eq 'Preferred' -and $_.IPAddress -notmatch '^(127\.|::1|fe80:)'} | Sort-Object InterfaceIndex,IPAddress)
    $ipRead=$true
    $ipEvidence=@($ipRows | ForEach-Object {"接口 #$($_.InterfaceIndex) · $($_.AddressFamily)"} | Sort-Object -Unique)
}catch{}
$ipStatus=if($ipEvidence.Count){'info'}else{'unknown'}
Add-Check 'ip-stack' '网络链路' 'IPv4 / IPv6 接口' $ipStatus '只列本机接口与协议，不显示 IP。' $ipEvidence '这里只检查本机，公网出口需要单独验证。'
Add-Check 'public-egress' '网络链路' '公网出口' 'unknown' '尚未查询公网出口。可以检查一次，也可单独开启自动检查。' @() '如选择人工核对，请在专用 Firefox 中检查实际出口，切换节点或模式后撤销旧确认。' $false
foreach($id in $script:networkLabels.Keys){
    $tip=if($id -in 'proxy-upstream','ip-change'){'从公网出口卡片选择检查一次或 Firefox 深度检测。'}else{'从公网出口卡片选择 Firefox 深度检测。'}
    Add-Check $id '网络链路' $script:networkLabels[$id] 'unknown' '本轮未进行此项联网检测。' @() $tip
}

$routeRows=@();$routeEvidence=@();$networks=@();$routeRead=$false
try{
    $routeRows=@(Get-NetRoute -ErrorAction Stop | Where-Object {$_.DestinationPrefix -in '0.0.0.0/0','::/0'} | Sort-Object InterfaceIndex,DestinationPrefix,NextHop)
    $routeRead=$true
    $routeEvidence=@($routeRows|ForEach-Object {"接口 #$($_.InterfaceIndex) · $($_.AddressFamily) · 跃点 $($_.RouteMetric)"})
}catch{}
try{$networks=@(Get-NetConnectionProfile -ErrorAction Stop | Sort-Object InterfaceIndex)}catch{}
$routeStatus=if($routeEvidence.Count){'info'}else{'unknown'}
Add-Check 'default-routes' '网络链路' '默认路由' $routeStatus '盘点 IPv4 与 IPv6 默认路由，不主动发包。' $routeEvidence '核实当前接口是否符合预期。'

$ipv6=Get-ClaudeIpv6State -Addresses $ipRows -Routes $routeRows -AddressRead $ipRead -RouteRead $routeRead
Add-Check 'ipv6-local' '网络链路' '电脑有没有 IPv6 通路' $ipv6.Status $ipv6.Summary $ipv6.Evidence '这里只看电脑。要核对代理的 IPv6 出口，选择「Firefox 深度检测」。'
$related=@();$processRead=$false
$processNames=if($ChatOnly){@('firefox')}else{@('firefox','claude','claude-code')}
try{$related=@(Get-Process -ErrorAction Stop | Where-Object {$_.ProcessName -in $processNames});$processRead=$true}catch{}
$processEvidence=@($related | Group-Object ProcessName|ForEach-Object {"$($_.Name) · $($_.Count) 个进程"})
$processStatus=if($processRead){'info'}else{'unknown'}
$processSummary=if($related.Count){'按程序名盘点。Firefox 规则不覆盖独立桌面程序或命令行。'}elseif($processRead){'暂未检测到相关程序。'}else{'无法读取进程。'}
$processLabel=if($ChatOnly){'Firefox 相关进程'}else{'Claude / Firefox 相关进程'}
Add-Check 'protected-processes' '网络链路' $processLabel $processStatus $processSummary $processEvidence '桌面版和助手程序需要另行选择并检查对应的规则组。'
$connection=Get-ClaudeFirefoxConnections $tcp $related $proxyPort ($processRead -and $tcpRead)
$connectionSummary=if($connection.Status -eq 'review'){'发现 Firefox 已建立非回环 TCP 连接。请核对其他窗口、旧连接及实际程序路径。'}elseif($connection.Status -eq 'unknown'){'未能读取完整连接快照。'}else{'仅显示采样时所有 Firefox 进程的已建立 TCP 连接。'}
Add-Check 'firefox-connections' '网络链路' 'Firefox 连接快照' $connection.Status $connectionSummary @("到配置端口 $($connection.ToProxy) 条 · 非回环 $($connection.Remote) 条") '快照无法确认 UDP 目的地、其他时刻的流量或代理的上游。'


$firewallStatus='unknown';$blockStatus='unknown';$blockEvidence=@();$firewallEvidence=@()
$blockSummary='未能核对规则与拦截事件。';$firewallSummary='有效策略或正在运行的程序路径不可读。'
$runtime=$null
$appIds=@($Config.firewall.appIds | Where-Object {$_} | Sort-Object -Unique)
$required=[bool]($entry.RequireFirewall -or $appIds.Count -or $Config.firewall.executablePaths)
if(-not $appIds.Count){$appIds=@('Firefox')}
if($entry.RequireFirewall -and 'Firefox' -notin $appIds){$appIds+='Firefox'}
$expected=@($Config.firewall.executablePaths|Where-Object {$_})
if($shortcutValid){$expected+=$shortcutExe}
try{
    $coverage=@(foreach($id in $appIds){& (Join-Path $PSScriptRoot 'Test-ProxyOnly.ps1') -AppId $id -SinceMinutes 60 -RulesAndEventsOnly})
    $runtime=Get-ProxyOnlyRuntimeCoverage -ExecutablePaths $expected -AppIds $appIds -Coverage $coverage
    $firewallEvidence=@("已登记的路径 $($runtime.Programs.Count) 个 · 运行中 $($runtime.RuntimePaths.Count) 个 · 未覆盖 $($runtime.MissingPaths.Count) 个")
    if(-not $shortcutValid){$firewallSummary='无法从专用入口确认要保护的 Firefox 程序。'}
    elseif($runtime.Status -eq 'pass'){
        $firewallStatus='pass'; $firewallSummary='所选程序和正在运行的同名程序路径均已核对 IPv4 与 IPv6 有效规则。'
    }elseif($runtime.Status -eq 'review'){
        $firewallStatus='review';$firewallSummary='存在未覆盖的程序路径、规则缺失或禁用。请重新预演并核对范围。'
    }elseif($runtime.Status -eq 'absent'){
        if($required){$firewallStatus='review';$firewallSummary='入口或配置要求的防火墙规则缺失。'}
        else{$firewallSummary='未部署可选的 Firefox 规则。不能据此证明有程序级保护。'}
    }
    $blocks=@($coverage | ForEach-Object {$_.Blocks5157})
    $matched=($blocks|Measure-Object -Property Matched -Sum).Sum
    $tcp443=($blocks|Measure-Object -Property Tcp443 -Sum).Sum
    $dns53=($blocks|Measure-Object -Property Dns53 -Sum).Sum
    $udp=($blocks|Measure-Object -Property Udp -Sum).Sum
    $blockEvidence=@("TCP/443=$tcp443   TCP+UDP/53=$dns53   UDP=$udp","日志状态 $($blocks.ReadStatus -join ', ')")
    if($runtime.Status -eq 'absent'){$blockStatus='na';$blockSummary='没有对应规则可关联。'}
    elseif(@($blocks|Where-Object {$_.Truncated -or $_.UnreadableEvents -or $_.DeviceMappingIncomplete -or $_.MissingOrigin -or $_.ReadStatus -notin 'read','no-events'}).Count){
        $blockSummary='拦截事件不可读或归属不全。不能据此判断断线效果。'
    }else{
        $blockStatus='info'
        $blockSummary=if($matched){"近 60 分钟确认 $matched 条匹配的出站拦截事件。"}else{'近 60 分钟未找到匹配事件，尚无防火墙实际拦截证据。'}
    }
}catch{$firewallStatus='unknown';$blockStatus='unknown';$firewallSummary='核对防火墙时出错，无法验证。'}
Add-Check 'firewall-coverage' '网络链路' '程序防火墙配置' $firewallStatus $firewallSummary $firewallEvidence '规则按程序路径生效，共用程序的所有窗口都受影响。更新前确认旧版助手程序是否仍需保护。' $true $required
$winFirewall=Get-ClaudeFirewallState
Add-Check 'windows-firewall' '网络链路' 'Windows 防火墙开关' $winFirewall.Status $winFirewall.Summary $winFirewall.Evidence '核对 Windows 防火墙服务和三类网络的有效策略。' $true $true
Add-Check 'firewall-5157' '网络链路' '拦截事件 5157' $blockStatus $blockSummary $blockEvidence '拦截记录只证明对应的连接被阻止，无记录也可能是程序没有尝试直连。'
Add-Check 'kill-switch' '网络链路' 'DigiLink 端口关闭实测' 'unknown' '还没有可用的断线记录。自动复查不会替你断网。' @('另有一项专门检查端口仍开着的情况。') '保存工作、关闭 Claude 后点「断线实测」，按提示完成连接、断开和恢复。'
Add-Check 'upstream-loss-test' '网络链路' '上游断线实测' 'unknown' '尚未验证 DigiLink 开着、线路中断时，专用火狐会不会直接联网。' @('先关闭 Claude。仅在电脑能联网、DigiLink 本机端口仍开着且确认上游已断时测试。') '我已实测，专用火狐断线前能打开新网页，断线时打不开，恢复后又能打开。' $false
$location=Get-ClaudeLocationAudit
$locationHint=if($location.Manual){'打开 Windows 设置 → 隐私和安全性 → 位置，确认第一项「定位服务」为关，再勾选下方确认框。'}
    else{'看「设置 → 隐私和安全性 → 位置」中第一项「定位服务」。保存的允许记录不能证明总开关已打开。'}
Add-Check 'windows-location' '定位权限' 'Windows 定位权限' $location.Status $location.Summary $location.Evidence $locationHint (-not $location.Manual)
foreach($item in @(
    @{Id='firefox-location';Title='Firefox 网页定位';Issues=$guard.LocationIssues;Details='定位开关与默认拒绝设置'},
    @{Id='firefox-devices';Title='摄像头、麦克风与通知';Issues=$guard.DeviceIssues;Details='默认拒绝请求的设置'}
)){
    $status=if(-not $guard.Readable){'unknown'}elseif($item.Issues.Count){'review'}else{'pass'}
    $summary=if($status -eq 'pass'){"专用配置中的$($item.Details)符合预期。"}else{"未确认$($item.Details)，或保存值存在冲突。"}
    Add-Check $item.Id '定位权限' $item.Title $status $summary $item.Issues '只核对保存的默认设置。已有站点授权及实际使用情况请在专用窗口内核对。' $true $true
}
$updated=Get-ClaudeUpdateProtection -FirefoxPath $shortcutExe -Checks $script:Checks
# Only a verified, independent Firefox proxy may demote a system-list
# advisory. Keep its evidence, binding and all active Firefox findings.
if($ChatOnly -and $proxyGuardStatus -eq 'pass' -and $updated.Status -eq 'pass' -and
    $listenerStatus -eq 'pass' -and $localAudit.Extensions.Status -eq 'pass' -and
    $proxyAudit.Layers.Status -eq 'pass' -and $connection.Status -eq 'info'){
    $systemList=$script:Checks | Where-Object id -eq 'proxy-bypass'
    if($systemList.status -eq 'review'){
        $systemList.status='info'
        $systemList.summary='专用火狐使用独立代理。系统例外仅作提醒。'+$systemList.summary
    }
}
Add-Check 'firefox-update' '浏览器隔离' 'Firefox 当前版本的保护' $updated.Status $updated.Summary $updated.Evidence '每次复查都按当前程序重验，更新后请留意路径、签名与规则覆盖。'
if($ChatOnly){
    Add-Check 'claude-permissions' 'Claude Code' '配置的工具权限' 'na' '' @() ''
    Add-Check 'claude-activity' 'Claude Code' '近期工具活动摘要' 'na' '' @() ''
}else{
    $settingsPaths=@(
        (Join-Path $env:USERPROFILE '.claude\settings.json'),
        (Join-Path $env:USERPROFILE '.claude\settings.local.json'),
        (Join-Path (Get-Location) '.claude\settings.json'),
        (Join-Path (Get-Location) '.claude\settings.local.json')
    ) | Select-Object -Unique
    $perm=Get-ClaudePermissions $settingsPaths
    $lookback=if($Config.claudeCode.activityLookbackDays){[int]$Config.claudeCode.activityLookbackDays}else{7}
    $activity=Get-ClaudeActivity (Join-Path $env:USERPROFILE '.claude\projects') $lookback
    $claudeCommand=Get-Command claude -CommandType Application -ErrorAction SilentlyContinue
    $claudePresent=($claudeCommand -or $perm.present -or $perm.unreadable -or $activity.Present -or $activity.Partial)
    $permStatus=if(-not $claudePresent){'na'}elseif($perm.allow){'review'}elseif($perm.unreadable){'unknown'}elseif($perm.deny+$perm.ask){'info'}else{'unknown'}
    Add-Check 'claude-permissions' 'Claude Code' '配置的工具权限' $permStatus "allow=$($perm.allow), ask=$($perm.ask), deny=$($perm.deny)" @("检查配置 $($perm.present) 份 · 未能完整读取 $($perm.unreadable) 份") '只计用户级和当前工作目录配置中的有效规则。存在授权并不说明工具已经执行。'
    $activityEvidence=@($activity.Counts.GetEnumerator() | Sort-Object Name | ForEach-Object {"$($_.Name)=$($_.Value)"})
    $activityStatus=if(-not $claudePresent){'na'}elseif($activity.Partial){'unknown'}elseif($activityEvidence.Count){'info'}else{'unknown'}
    if($activity.Partial){$activityEvidence+='记录过大、格式异常或超过读取时限，统计不完整。'}
    Add-Check 'claude-activity' 'Claude Code' '近期工具活动摘要' $activityStatus "本机解析最近 $lookback 天的助手工具调用记录，仅显示分类计数。" $activityEvidence '计数不代表具体数据已传输。核对权限和当前任务，不要分享日志原文。'
}
Add-Check 'connectors' '第三方内容' '连接器和云端授权' 'unknown' '安心灯不会登录账号查看授权。' @() '已核对 Claude 中连接的服务和权限范围，只保留需要的授权，或未使用连接器。' $false
Add-Check 'plugin-access' '第三方内容' '插件和外部工具' 'unknown' '本机无法确认所有外部工具能读取哪些内容。' @() '已核对插件和外部工具的来源、可读文件和执行权限，或未使用这些工具。' $false
Add-Check 'external-content' '第三方内容' '分享给第三方的内容' 'unknown' '安心灯不会读取对话、附件或密钥。' @() '已确认要分享的资料可以外发，已移除密码、密钥和无关个人信息，或没有对外分享。' $false
$profileId=Get-ClaudeContextHash @('profile-v3',$env:USERPROFILE,$claudeSafePath,$shortcutExe)
$listenerPid=0; $listenerTime=''; $userStamp='';$firefoxStamp='';$proxyStamp=''
if($profileValid -and $shortcutValid){
    try{$userStamp=Get-ClaudeFileDigest (Join-Path $claudeSafePath 'user.js')}catch{}
    $firefoxStamp=Get-ClaudeFileStamp $shortcutExe
}
if($listenerStatus -eq 'pass'){
    $listenerPid=[int]$listener.ProcessId
    try{$listenerTime=(Get-Process -Id $listenerPid -ErrorAction Stop).StartTime.ToUniversalTime().Ticks}catch{}
    $proxyStamp=Get-ClaudeFileStamp $listener.Path
}
$clientStamp=''
if($proxyStamp){$clientStamp=Get-ClaudeFileStamp (Join-Path ([IO.Path]::GetDirectoryName($listener.Path)) 'Digilink.exe')}
$versions=Get-ClaudeVersionSnapshot -FirefoxStamp $firefoxStamp -CoreStamp $proxyStamp -ClientStamp $clientStamp -ReadOnly:([bool]$ConfigPath)
Add-Check 'update-baseline' '设备环境' '系统和程序更新提醒' $versions.Status $versions.Summary $versions.Evidence '升级或重装后，复查专用入口、端口和防火墙，再按需重做断线实测。'
$parts=@($userStamp,$firefoxStamp,$proxyStamp,$proxyPort,$firewallStatus,$winFirewall.Status,$proxyAudit.Binding,$versions.Binding,$tz,$uiCulture)
$parts+=@($networks | ForEach-Object {"$($_.InterfaceIndex)|$($_.Name)|$($_.NetworkCategory)"})
$parts+=@($dnsRows|ForEach-Object {"$($_.InterfaceIndex)|$($_.AddressFamily)|$($_.ServerAddresses -join ',')"})
$parts+=@($ipRows|ForEach-Object {"$($_.InterfaceIndex)|$($_.IPAddress)"})
$parts+=@($routeRows|ForEach-Object {"$($_.InterfaceIndex)|$($_.DestinationPrefix)|$($_.NextHop)|$($_.RouteMetric)"})
$parts+=@($runtime.RuleNames|Sort-Object)
# During a deliberate DigiLink restart only the listener process may change.
$stableBinding=Get-ClaudeContextHash (@('probe-v2',$profileId)+$parts)
$parts+=@($listenerPid,$listenerTime)
$complete=[bool]($winFirewall.Status -eq 'pass' -and $versions.Binding -and $proxyAudit.Binding -and $uiCulture -and $profileValid -and $shortcutValid -and $proxyStamp -and $firefoxStamp -and $userStamp -and $listenerTime -and
    $networks.Count -and $routeRows.Count -and $dnsRows.Count -and $ipRows.Count -and $dnsGuardStatus -eq 'pass' -and
    $webrtcStatus -eq 'pass' -and $connection.Status -eq 'info' -and $listenerStatus -eq 'pass' -and
    ($firewallStatus -eq 'pass' -or (-not $required -and $runtime.Status -eq 'absent')))
$key=Get-ClaudeNetworkKey -ProfileId $profileId -Parts $parts -Complete $complete
foreach($c in $script:Checks){
    if($c.id -in 'firefox-proxy-guard','webrtc','firefox-dns-guard'){$c.blocking=$true}
    if($c.status -eq 'na'){continue}
    if($c.id -eq 'windows-location'){
        if($location.Manual -and $location.Binding -cmatch '\A[a-f0-9]{64}\z'){
            $c.confirmationKey=Get-ClaudeContextHash @('location-switch-v1',$profileId,$location.Binding)
        }
        continue
    }
    if($c.id -eq 'external-link-test'){
        if($links.Binding -cmatch '^[a-f0-9]{64}$' -and $userStamp -and $firefoxStamp -and $profileValid){
            $c.confirmationKey=Get-ClaudeContextHash @('link-v1',$profileId,$links.Binding,$userStamp,$firefoxStamp)
        }
        continue
    }
    if($c.automated -and $c.id -notin $script:networkLabels.Keys -and $c.id -notin 'kill-switch','dns-disconnect-test'){continue}
    if($c.category -eq '网络链路'){
        if($key){$c.confirmationKey=Get-ClaudeContextHash @($key,$c.id)}
    }else{$c.confirmationKey=Get-ClaudeContextHash @($profileId,$c.id)}
}
$report=[pscustomobject][ordered]@{
    schemaVersion=3; chatOnly=[bool]$ChatOnly; generatedAt=(Get-Date).ToString('o');profileId=$profileId
    proxyPort=[int]$proxyPort;listenerPid=$listenerPid
    probeBinding=$stableBinding;watchBinding=''
    mode='offline-local';overall=$null;readiness=$null;counts=$null;checks=$script:Checks.ToArray()
    disclaimer='只涵盖列出的检查范围，不能保证账号安全或网络始终走同一路径。'
}
Set-ClaudeProbeFindings -Report $report
Invoke-ClaudeNetworkAudit -Report $report -Entry $entry -BrowserStamp $firefoxStamp -UserStamp $userStamp `
    -Simple:$CheckEgress -Deep:$CheckBrowserNetwork -ExpectedCountry ([string]$ExpectedCountry).ToUpperInvariant()
Set-ClaudeUpstreamBinding $report
# Deep checks may outlive the 15-second monitor freshness window. Sample the
# actual session and its watcher together, only after those checks finish.
$sessionRow=$report.checks | Where-Object id -eq 'firefox-session'
if($entry.Valid){
    try{
        $current=Get-ClaudeRunningLinkStatus $entry
        $sessionRow.status=$current.Status; $sessionRow.summary=$current.Summary; $sessionRow.evidence=$current.Evidence
    }catch{$sessionRow.status='unknown';$sessionRow.summary='无法复核专用窗口。';$sessionRow.evidence=@()}
}
$watchAudit=Get-ClaudeWatchAudit $entry $sessionRow.status
$watchRow=$report.checks | Where-Object id -eq 'disconnect-close'
$watchRow.status=$watchAudit.Status; $watchRow.summary=$watchAudit.Summary
$watchRow.blocking=($sessionRow.status -eq 'pass')
if($watchAudit.Proof){
    $report.watchBinding=Get-ClaudeWatchBinding $watchAudit.Proof
    $null=Revoke-ClaudeStaleWatch $report
}
$report.generatedAt=(Get-Date).ToString('o')
Update-ClaudeSafetyReport -Report $report
if($OutputPath){
    $OutputPath=Resolve-ClaudeLocalPath ($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath))
    if([IO.Path]::GetExtension($OutputPath) -ne '.json'){throw '请为脱敏报告选择新的本地 .json 文件。'}
    $parent=[IO.Path]::GetDirectoryName($OutputPath)
    for($ancestor=$parent; $ancestor -and $ancestor.Length -gt 3; $ancestor=[IO.Path]::GetDirectoryName($ancestor)){
        if([IO.Directory]::Exists($ancestor) -and [IO.File]::GetAttributes($ancestor) -band [IO.FileAttributes]::ReparsePoint){throw '报告不能写入重定向目录。'}
    }
    $null=[IO.Directory]::CreateDirectory($parent)
    # Portable export deliberately strips all local identifiers and confirmation bindings.
    $safe=$report | Select-Object schemaVersion,chatOnly,generatedAt,mode,overall,readiness,counts,disclaimer,@{n='checks';e={@($_.checks|Select-Object * -ExcludeProperty confirmationKey)}}
    $jsonText=$safe|ConvertTo-Json -Depth 8
    $bytes=[Text.UTF8Encoding]::new($false).GetBytes($jsonText)
    $outputStream=[IO.File]::Open($OutputPath,'CreateNew','Write','None')
    try{$outputStream.Write($bytes,0,$bytes.Length)}finally{$outputStream.Dispose()}
}
if($Json){
    if([Console]::IsOutputRedirected){[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)}
    $report | ConvertTo-Json -Depth 8 -Compress
}else{$report}
