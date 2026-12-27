[CmdletBinding()]
param(
    [string]$ConfigPath,
    [switch]$Full,
    [switch]$SelfTest
)

$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'ClaudeSafetyState.ps1')
. (Join-Path $PSScriptRoot 'DevicePreset.ps1')
. (Join-Path $PSScriptRoot 'ClaudeSafeWatch.ps1')
if(-not $SelfTest){
    $createdNew=$false
    $script:singleInstanceMutex=[System.Threading.Mutex]::new($true,'Local\ClaudeSafetyLight',[ref]$createdNew)
    if(-not $createdNew){$script:singleInstanceMutex.Dispose(); return}
}
Add-Type -AssemblyName PresentationFramework,PresentationCore,WindowsBase,System.Windows.Forms

$collector=Join-Path $PSScriptRoot 'Collect-ClaudeSafety.ps1'
$colors=@{pass='#2BB673';review='#E45454';risk='#E45454';unknown='#7E8794';info='#3B82F6';na='#596273'}
$labels=@{pass='已验证通过';review='需要处理';risk='风险';unknown='无法确定';info='状态说明';na='不适用'}
$lampColors=@{pass='#2ED47A';risk='#EF4444';unknown='#8A94A3'}
$categoryOrder=@('账号与付款','设备环境','浏览器隔离','网络链路','定位权限','Claude Code','第三方内容')
$categoryNames=@{
    '账号与付款'='账号与付款'; '设备环境'='设备环境'; '浏览器隔离'='浏览器隔离'
    '网络链路'='网络链路'; '定位权限'='隐私权限'; 'Claude Code'='Claude Code'; '第三方内容'='第三方内容'
}
$categoryShort=@{
    '账号与付款'='账号'; '设备环境'='设备'; '浏览器隔离'='浏览器'; '网络链路'='网络'
    '定位权限'='隐私'; 'Claude Code'='Code'; '第三方内容'='第三方'
}
$categoryHints=@{
    '账号与付款'='登录、账号资料和付款方式'
    '设备环境'='时间、语言与键盘布局'
    '浏览器隔离'='专用 Profile、启动入口与 WebRTC'
    '网络链路'='代理、DNS、出口、路由与断线保护'
    '定位权限'='Windows 与 Firefox 定位权限'
    'Claude Code'='本地工具权限与近期活动；网页版用户通常不适用'
    '第三方内容'='连接器、插件与外部 API'
}

$script:auditRunning=$false
$script:latestReport=$null
$script:shuttingDown=$false
$script:lights=@{}
$script:detailPanel=$null
$script:detailCategory=$null
$script:process=$null
$script:testProcess=$null
$script:watchPort=0
$script:watchOwner=0
$script:wasListening=$null
$script:watchAlert=''
$script:watchInvalidated=$false
$script:egressAuto=$false
$script:scheduleClock=[Diagnostics.Stopwatch]::StartNew()
$script:localAt=0.0
$script:deepAt=0.0
$script:scheduledDeep=$false
$script:egressCache=@{}
$script:expiredRows=@{}
$script:proxyRows=@('public-egress','proxy-upstream','ip-change')
$script:browserRows=@('firefox-egress','ipv4-egress','ipv6-egress','dns-egress','egress-consistency')
$script:onlineRows=$script:proxyRows+$script:browserRows
$script:egressRequested=$false
$script:browserRequested=$false
$script:presetPrompt=$false
$script:regionOptions=$null
$script:probePath=Join-Path $PSScriptRoot 'Test-ClaudeSafeDisconnect.ps1'
$script:externalPath=Join-Path $PSScriptRoot 'Test-ExternalLink.ps1'
$script:disconnectRows=@('kill-switch','dns-disconnect-test','upstream-loss-test')
$script:auditMessage='正在检查，请稍候…'
$script:manualStatePath=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'ClaudeSafety\Confirmations\current.json'
$script:manualState=New-ClaudeConfirmationState
$script:lightPath=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'ClaudeSafety\Light\preferences.json'
$script:lightPreferences=New-ClaudeLightPreferences
$script:chatSkipped=@('账号与付款','Claude Code','第三方内容')
$script:chatCategories=@($categoryOrder | Where-Object {$_ -notin $script:chatSkipped})
$script:skipColor='#B8C3D2'
$script:stateMessage=''
if(-not $SelfTest){
    $script:lightPreferences=Read-ClaudeLightPreferences $script:lightPath
    $script:manualState=Read-ClaudeConfirmationState $script:manualStatePath
    $legacyPath=Join-Path (Split-Path $PSScriptRoot -Parent) 'state\manual-confirmations.json'
    if($script:manualState.invalid){$script:stateMessage='确认记录无法读取，请重新核对。'}
    elseif(-not [IO.File]::Exists($script:manualStatePath) -and [IO.File]::Exists($legacyPath)){
        $script:stateMessage='旧版勾选缺少时间和环境记录，请重新核对。'
    }
}

$script:browserAuto=$script:lightPreferences.deepEvery5Minutes
$script:egressCountry=$script:lightPreferences.expectedCountry

function Get-Brush([string]$value){
    return [Windows.Media.BrushConverter]::new().ConvertFrom($value)
}

# The Windows theme can paint disabled/hovered buttons white while a local
# Foreground stays white. Set both colours on the rendered template instead.
$script:dashboardButtonTemplate=[Windows.Markup.XamlReader]::Parse(@'
<ControlTemplate xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
                 xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml" TargetType="Button">
  <Grid SnapsToDevicePixels="True">
    <Border x:Name="Surface" Background="{TemplateBinding Background}" CornerRadius="3"
            Padding="{TemplateBinding Padding}">
      <ContentPresenter x:Name="Caption" ContentSource="Content" RecognizesAccessKey="True"
                        HorizontalAlignment="{TemplateBinding HorizontalContentAlignment}"
                        VerticalAlignment="{TemplateBinding VerticalContentAlignment}"
                        TextElement.Foreground="{TemplateBinding Foreground}"/>
    </Border>
    <Border x:Name="FocusRing" BorderThickness="1" CornerRadius="3" IsHitTestVisible="False"/>
  </Grid>
  <ControlTemplate.Triggers>
    <Trigger Property="IsMouseOver" Value="True">
      <Setter TargetName="Surface" Property="Background" Value="#405578"/>
    </Trigger>
    <Trigger Property="IsPressed" Value="True">
      <Setter TargetName="Surface" Property="Background" Value="#23334C"/>
    </Trigger>
    <Trigger Property="IsKeyboardFocused" Value="True">
      <Setter TargetName="FocusRing" Property="BorderBrush" Value="#ADD5FF"/>
    </Trigger>
    <Trigger Property="IsEnabled" Value="False">
      <Setter TargetName="Surface" Property="Background" Value="#303947"/>
      <Setter TargetName="Caption" Property="TextElement.Foreground" Value="#C4CDDB"/>
    </Trigger>
  </ControlTemplate.Triggers>
</ControlTemplate>
'@)

function New-DashboardButton {
    $control=New-Object Windows.Controls.Button
    $control.Template=$script:dashboardButtonTemplate
    return $control
}

function Save-CurrentConfirmations {
    if($SelfTest){return}
    try{
        Save-ClaudeConfirmationState $script:manualStatePath $script:manualState
        if($script:manualState.expired){
            $script:stateMessage='环境已变化或确认已过期，请重新核对。'
            $script:manualState.expired=$false
        }
    }catch{
        $script:manualState.entries.Clear()
        $script:manualState.dirty=$true
        if($script:latestReport){Sync-ClaudeSafetyConfirmations $script:latestReport $script:manualState}
        $script:stateMessage='确认记录未能保存，暂不采用人工勾选。'
    }
}

function Get-LampDescription([string]$status){
    switch($status){
        'pass' {'绿色：本类有明确证据通过'}
        'risk' {'红色：本类存在需要处理的项目'}
        default {'灰色：本类未知、未验证或不适用'}
    }
}

# Full dashboard. It is created once but remains hidden until the user asks for details.
$window=New-Object Windows.Window
$window.Title='Claude 安心检查 · 完整界面'
$window.MinWidth=750
$window.Width=[math]::Min(980.0,[Windows.SystemParameters]::WorkArea.Width)
$window.Background=Get-Brush '#11151C'
$window.WindowStartupLocation='CenterScreen'

$root=New-Object Windows.Controls.DockPanel; $root.Margin='16,12,8,6'; $window.Content=$root
$header=New-Object Windows.Controls.StackPanel; [Windows.Controls.DockPanel]::SetDock($header,'Top'); $root.Children.Add($header)|Out-Null
$titleRow=New-Object Windows.Controls.DockPanel; $titleRow.Margin='0,0,8,8'; $header.Children.Add($titleRow)|Out-Null
$chatOnlyBox=New-Object Windows.Controls.CheckBox; $chatOnlyBox.Content='只用网页聊天'; $chatOnlyBox.IsChecked=[bool]$script:lightPreferences.chatOnly
$chatOnlyBox.VerticalAlignment='Center'; $chatOnlyBox.Margin='10,0,0,0'; $chatOnlyBox.Foreground=Get-Brush '#D7DCE3'
$chatOnlyBox.ToolTip='仅看设备、浏览器、网络与隐私。取消勾选可恢复完整检查。切换只触发本机复查。'
[Windows.Controls.DockPanel]::SetDock($chatOnlyBox,'Right'); $titleRow.Children.Add($chatOnlyBox)|Out-Null
$title=New-Object Windows.Controls.TextBlock; $title.Text='Claude 安心检查'; $title.FontSize=24; $title.FontWeight='SemiBold'; $title.Foreground='White'; $titleRow.Children.Add($title)|Out-Null
$subtitle=New-Object Windows.Controls.TextBlock; $subtitle.Text='绿灯有证据，红灯需处理，灰灯未知或不适用'; $subtitle.Margin='16,0,0,0'; $subtitle.VerticalAlignment='Center'; $subtitle.Foreground=Get-Brush '#AEB7C4'; $titleRow.Children.Add($subtitle)|Out-Null
$subtitle.TextTrimming='CharacterEllipsis'
$toolbar=New-Object Windows.Controls.StackPanel; $toolbar.Orientation='Horizontal'; $header.Children.Add($toolbar)|Out-Null
$refresh=New-DashboardButton; $refresh.Content='重新检查'; $refresh.Padding='18,7'; $refresh.Margin='0,0,12,10'; $refresh.Background=Get-Brush '#6256DC'; $refresh.Foreground='White'; $refresh.BorderThickness=0; $toolbar.Children.Add($refresh)|Out-Null
$autoRefresh=New-Object Windows.Controls.CheckBox; $autoRefresh.Content='每 60 秒自动复查'; $autoRefresh.IsChecked=$script:lightPreferences.autoRefresh; $autoRefresh.VerticalAlignment='Center'; $autoRefresh.Margin='0,0,18,10'; $autoRefresh.Foreground=Get-Brush '#D7DCE3'; $toolbar.Children.Add($autoRefresh)|Out-Null
$autoRefresh.ToolTip='每分钟检查本机。取消勾选会暂停定时联网，已开始的检查会完成。'
$compact=New-Object Windows.Controls.CheckBox; $compact.Content='紧凑悬浮窗'; $compact.IsChecked=$script:lightPreferences.compact; $compact.VerticalAlignment='Center'; $compact.Margin='0,0,18,10'; $compact.Foreground=Get-Brush '#D7DCE3'; $toolbar.Children.Add($compact)|Out-Null
function New-ToolbarButton([string]$caption){
    $b=New-DashboardButton; $b.Content=$caption; $b.Padding='12,6'; $b.Margin='0,0,8,10'
    $b.Background=Get-Brush '#2A3442'; $b.Foreground='White'; $b.BorderThickness=0
    $toolbar.Children.Add($b)|Out-Null
    return $b
}
$historyButton=New-ToolbarButton '灯色记录'
$testButton=New-ToolbarButton '断线实测…'
$testButton.ToolTip='先查看范围及提示，准备好后才会启动测试。'
$testButton.IsEnabled=$false
$guideButton=New-ToolbarButton '使用前后'
$guideButton.ToolTip='查看连接、外链核对与退出顺序。打开说明不会启动检测。'
$summary=New-Object Windows.Controls.TextBlock; $summary.FontSize=14; $summary.Margin='0,0,0,9'; $summary.Foreground='White'; $summary.TextWrapping='Wrap'; $header.Children.Add($summary)|Out-Null
$cards=New-Object Windows.Controls.Primitives.UniformGrid; $cards.Columns=2; $root.Children.Add($cards)|Out-Null

$script:guideSteps=[ordered]@{
    '1   先选范围，再看网络'='「只用网页聊天」只显示设备、浏览器、网络和隐私四盏灯。取消勾选即可恢复七盏灯。连接 DigiLink 后点「重新检查」，核对代理、防火墙与专用配置。'
    '2   按需查出口'='打开「网络链路 → 公网出口」，可单次检测，或勾选「每 5 分钟自动深度检测」。会记住本机选择。主界面取消自动复查可暂停。检测网站会看到测试出口，bash.ws 还可见 DNS 解析器。'
    '3   检查后再进入 Claude'='双击「Claude 安心使用」，先看第三方 IP 检测页。核对出口、DNS、WebRTC 和安心灯，有异常先停下。确认后在同一窗口按 Ctrl+L 输入 claude.ai。外部链接可在「浏览器隔离」中测试，用 about:support 核对专用目录。'
    '4   断线时先停用'='在「网络链路 → 断线自动关窗」单独开启。下次从专用入口启动后，端口消失或连续 3 次连接失败会请求关闭专用窗口。请处理未保存提示。做「断线实测」前先保存工作并退出专用 Firefox。'
    '5   用完再断开'='保存工作，关闭 Claude 网页和专用 Firefox，退出仍在运行的 Claude 客户端与 Claude Code，最后再断开 DigiLink。'
}

function New-UsageGuide {
    $panel=New-Object Windows.Controls.StackPanel; $panel.Margin='20,14,20,6'
    foreach($step in $script:guideSteps.GetEnumerator()){
        $heading=New-Object Windows.Controls.TextBlock; $heading.Text=$step.Key
        $heading.FontSize=16; $heading.FontWeight='SemiBold'; $heading.Foreground=Get-Brush '#B8C9FF'
        $panel.Children.Add($heading)|Out-Null
        $text=New-Object Windows.Controls.TextBlock; $text.Text=$step.Value; $text.Margin='0,4,0,14'
        $text.TextWrapping='Wrap'; $text.Foreground=Get-Brush '#E0E6F0'; $text.LineHeight=20; $text.FontSize=13
        $panel.Children.Add($text)|Out-Null
    }
    return $panel
}

function Show-UsageGuide {
    if($SelfTest){return}
    $dialog=New-Object Windows.Window; $dialog.Title='Claude 安心灯 · 使用前后'; $dialog.Owner=$window
    $dialog.WindowStartupLocation='CenterOwner'; $dialog.Background=Get-Brush '#11151C'
    $dialog.Width=620; $dialog.Height=[Math]::Min(590.0,[Windows.SystemParameters]::WorkArea.Height)
    $guide=New-Object Windows.Controls.ScrollViewer; $guide.VerticalScrollBarVisibility='Auto'
    $guide.HorizontalScrollBarVisibility='Disabled'; $guide.Content=New-UsageGuide
    $dialog.Content=$guide
    $dialog.ShowDialog()|Out-Null
}

function Add-ExternalLinkControls($body){
    $open=New-DashboardButton; $open.Content='打开本机测试链接'; $open.Padding='12,6'
    $open.Background=Get-Brush '#6256DC'; $open.Foreground='White'; $open.HorizontalAlignment='Left'
    $open.Margin='0,9,0,5'; $open.BorderThickness=0
    $available=[IO.File]::Exists($script:externalPath)
    $open.IsEnabled=($available -and -not $SelfTest -and -not $script:auditRunning -and -not $script:testProcess)
    $open.Add_Click({
        if($SelfTest -or $script:auditRunning -or $script:testProcess -or -not $script:latestReport){return}
        try{
            $file=Get-Item -LiteralPath $script:externalPath -Force
            if($file -isnot [IO.FileInfo] -or $file.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Invalid helper'}
            $ps=Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
            $arguments="-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy RemoteSigned -File `"$script:externalPath`""
            Start-Process -FilePath $ps -ArgumentList $arguments -WindowStyle Hidden -ErrorAction Stop
        }catch{[Windows.MessageBox]::Show('无法启动外链测试，请检查安心灯的安装文件。','外链测试','OK','Warning')|Out-Null}
    })
    $body.Children.Add($open)|Out-Null
    $hint=New-Object Windows.Controls.TextBlock; $hint.TextWrapping='Wrap'; $hint.Foreground=Get-Brush '#B6C5DA'
    $hint.Text=if(-not $available -and -not $SelfTest){'缺少外链测试组件，请更新或重新安装安心灯。'}
        else{'仅在点击后由 Windows 默认浏览器打开本机测试页，不含账号。再在该窗口打开 about:support 核对配置。'}
    $body.Children.Add($hint)|Out-Null
}

function Get-CheckSchedule([bool]$automatic,[bool]$requested,[bool]$deep=$false){
    if($script:auditRunning -and $requested){return '正在检测'}
    if(-not $deep -and $script:browserAuto){return '已包含在深度检测中'}
    if(-not $automatic){return '自动已关'}
    if($script:testProcess){return '断线实测期间已暂停'}
    if(-not $autoRefresh.IsChecked){return '自动已暂停，请开启主界面的自动复查'}
    if($deep){return '每 5 分钟检测'}
    return '每 60 秒检测'
}

function Get-OnlineNotice {
    $active=@()
    if($script:auditRunning){
        if($script:egressRequested){$active+='Cloudflare'}
        if($script:browserRequested){$active+='Firefox 深度检测'}
        if($active.Count){return "正在运行 $($active -join ' 和 ')，当前显示上次结果。"}
    }
    if($script:browserAuto){
        if($script:testProcess -or -not $autoRefresh.IsChecked){return '自动深度检测已暂停'}
        $seconds=[Math]::Max(0.0,$script:deepAt-$script:scheduleClock.Elapsed.TotalSeconds)
        if($seconds -lt 1){return '深度检测待启动'}
        return '每 5 分钟深测 · 下次 '+(Get-Date).AddSeconds($seconds).ToString('HH:mm:ss')
    }
    if(-not $script:egressAuto){return ''}
    $state=if($script:testProcess -or -not $autoRefresh.IsChecked){'已暂停'}else{'每 60 秒联网'}
    return "Cloudflare $state。"
}

function Add-WatchControls($body){
    $box=New-Object Windows.Controls.CheckBox
    $box.Content='断线时关闭专用 Firefox'
    $box.Foreground='White';$box.Margin='0,9,0,5'
    $box.IsChecked=if($SelfTest){$false}else{(Get-ClaudeWatchMode) -eq 'on'}
    $box.IsEnabled=(-not $script:testProcess -and -not $ConfigPath)
    $note=New-Object Windows.Controls.TextBlock
    $note.TextWrapping='Wrap';$note.Foreground=Get-Brush '#BDDAFF';$note.FontSize=12
    $note.Text='勾选后下次从专用入口启动生效，取消即可停止。运行时约每 5 秒经 DigiLink 连接 Cloudflare，对方可见出口 IP。单站故障也可能误关。独立运行，关闭安心灯或暂停复查不会停止监控。'
    $box.Tag=$note
    $box.Add_Click({
        param($sender,$eventArgs)
        $enabled=$sender.IsChecked -eq $true
        try{
            if(-not $SelfTest){Set-ClaudeWatchMode $enabled}
            $sender.Tag.Text=if($enabled){'已保存。请先保存工作，退出专用窗口，再从「Claude 安心使用」打开。当前窗口不会自动加入。'}else{'已取消。监控将在下一次轮询时停止。防火墙规则和安心灯复查保持不变。'}
        }catch{
            $sender.IsChecked=((Get-ClaudeWatchMode) -eq 'on')
            $sender.Tag.Text='无法保存。请核对本机文件权限并重新检查。'
        }
    })
    $null=$body.Children.Add($box);$null=$body.Children.Add($note)
    if($SelfTest){$script:testWatchBox=$box}
}

function Add-EgressControls($body){
    if(-not $script:regionOptions){
        $regions=@{}
        foreach($culture in [Globalization.CultureInfo]::GetCultures('SpecificCultures')){
            try{
                $region=[Globalization.RegionInfo]::new($culture.Name)
                $code=$region.TwoLetterISORegionName
                if($code -cmatch '^[A-Z]{2}$'){$regions[$code]=$region.DisplayName}
            }catch{}
        }
        $script:regionOptions=@([pscustomobject]@{Code='US';Name='美国 US'},[pscustomobject]@{Code='';Name='仅显示'})
        $script:regionOptions+=@(foreach($code in ($regions.Keys|Sort-Object)){
            if($code -ne 'US'){[pscustomobject]@{Code=$code;Name="$code · $($regions[$code])"}}
        })
    }
    $line=New-Object Windows.Controls.WrapPanel; $line.Margin='0,9,0,3'
    $caption=New-Object Windows.Controls.TextBlock; $caption.Text='预期地区'; $caption.Foreground='White'; $caption.Margin='0,6,7,0'
    $choice=New-Object Windows.Controls.ComboBox; $choice.Width=148; $choice.Height=30; $choice.Margin='0,0,10,4'
    $choice.DisplayMemberPath='Name'; $choice.SelectedValuePath='Code'; $choice.ItemsSource=$script:regionOptions
    $choice.SelectedValue=$script:egressCountry; $choice.MaxDropDownHeight=295
    $once=New-DashboardButton; $once.Content='Cloudflare 检查一次'; $once.Padding='12,4'; $once.Margin='0,0,14,4'
    $once.Height=30; $once.Background=Get-Brush '#6256DC'; $once.Foreground='White'; $once.BorderThickness=0
    $auto=New-Object Windows.Controls.CheckBox; $auto.Content='本次运行自动检查 Cloudflare'; $auto.Foreground='White'
    $auto.Margin='0,7,0,4'; $auto.IsChecked=$script:egressAuto
    $once.IsEnabled=$choice.IsEnabled=(-not $script:auditRunning -and -not $script:testProcess)
    if($script:auditRunning -and $script:egressRequested){$once.Content='检查中…'}
    $choice.Add_SelectionChanged({
        param($sender,$eventArgs)
        if($sender.SelectedIndex -lt 0 -or $script:auditRunning){return}
        $script:egressCountry=[string]$sender.SelectedValue
        $script:lightPreferences.expectedCountry=$script:egressCountry
        Save-LightPreferences
        Clear-EgressResult '预期地区已改变，请重新检查。'
    })
    $once.Add_Click({Run-Audit -WithEgress})
    $auto.IsEnabled=(-not $script:browserAuto)
    $auto.Add_Click({
        param($sender,$eventArgs)
        $script:egressAuto=($sender.IsChecked -eq $true)
        Update-AllViews
    })
    foreach($control in $caption,$choice,$once,$auto){$line.Children.Add($control)|Out-Null}
    $body.Children.Add($line)|Out-Null
    $info=New-Object Windows.Controls.TextBlock; $info.TextWrapping='Wrap'; $info.FontSize=12
    $info.Foreground=Get-Brush '#B6C5DA'; $info.Margin='0,0,0,3'
    $frequency=Get-CheckSchedule $script:egressAuto $script:egressRequested
    $info.Text="$frequency · 经 DigiLink 查询 Cloudflare，对方可见出口 IP。此项不启动 Firefox。"
    $body.Children.Add($info)|Out-Null

    $deepLine=New-Object Windows.Controls.WrapPanel; $deepLine.Margin='0,8,0,3'
    $deep=New-DashboardButton; $deep.Content='Firefox 深度检测'; $deep.Padding='12,4'; $deep.Height=30
    $deep.Background=Get-Brush '#23689B'; $deep.Foreground='White'; $deep.BorderThickness=0; $deep.Margin='0,0,14,4'
    $deep.IsEnabled=$once.IsEnabled
    if($script:auditRunning -and $script:browserRequested){$deep.Content='Firefox 检测中…'}
    $deep.Add_Click({Run-Audit -WithBrowserNetwork})
    $deepAuto=New-Object Windows.Controls.CheckBox; $deepAuto.Content='每 5 分钟自动深度检测'; $deepAuto.Foreground='White'
    $deepAuto.Margin='0,7,0,4'; $deepAuto.IsChecked=$script:browserAuto
    $deepAuto.Add_Click({
        param($sender,$eventArgs)
        $script:browserAuto=($sender.IsChecked -eq $true)
        $script:lightPreferences.deepEvery5Minutes=$script:browserAuto
        if($script:browserAuto){
            $script:egressAuto=$false
            $script:deepAt=0.0
        }
        Save-LightPreferences
        Update-AllViews
        Invoke-ScheduledAudit
    })
    foreach($control in $deep,$deepAuto){$deepLine.Children.Add($control)|Out-Null}
    $body.Children.Add($deepLine)|Out-Null
    $scope=New-Object Windows.Controls.TextBlock; $scope.TextWrapping='Wrap'; $scope.FontSize=12
    $scope.Foreground=Get-Brush '#B6C5DA'; $scope.Margin='0,0,0,3'
    $frequency=Get-CheckSchedule $script:browserAuto $script:browserRequested $true
    $scope.Text="$frequency · 检查代理、IPv4、IPv6 和 DNS。检测会通过 DigiLink 访问 Cloudflare、IP.SB 和 bash.ws，服务方可见测试出口 IP，bash.ws 还可见 DNS 解析器地址。`n本机会记住深测开关。开启后，安心灯启动时先测一次，此后每 5 分钟复查。取消勾选即可停止后续深测。"
    $body.Children.Add($scope)|Out-Null
    if($SelfTest){$script:testEgressControls=@{once=$once;auto=$auto;choice=$choice;deep=$deep;deepAuto=$deepAuto}}
}

function Clear-EgressResult([string]$reason,[string[]]$ids=$script:onlineRows){
    foreach($id in $ids){
        $script:egressCache.Remove($id)
        $script:expiredRows[$id]=$reason
    }
    if(-not $script:latestReport){return}
    foreach($item in $script:latestReport.checks){
        if($item.id -notin $ids){continue}
        $item.automated=$true; $item.status='unknown'
        $item.source=if($item.id -in $script:browserRows){'browser-probe'}else{'egress'}
        $item.summary=$reason; $item.evidence=@()
        $item.remediation='检查前核对预期地区。若切换了节点或模式，请重新查询。'
    }
    Sync-ClaudeSafetyConfirmations $script:latestReport $script:manualState
    Save-CurrentConfirmations
    Update-AllViews
}

# Reuse each result only on its original binding and timestamp. A new
# Cloudflare-only reading must never renew an older browser observation.
function Merge-EgressResult($report){
    $rows=@{}
    $alert=$false
    foreach($item in $report.checks){
        if($item.id -in $script:onlineRows){$rows[$item.id]=$item}
        # A system proxy or bypass list is advisory for these explicit probes.
        # Do not promote its review to a pass or discard a separately bound reading.
        if($item.category -eq '网络链路' -and ($item.status -eq 'risk' -or
            ($item.status -eq 'review' -and $item.id -notin 'proxy-layers','proxy-bypass','ipv6-local'))){$alert=$true}
        if($item.id -eq 'proxy-listener' -and $item.status -ne 'pass'){$alert=$true}
        if($item.id -in 'windows-firewall','firewall-coverage','firefox-update','proxy-extensions','webrtc-runtime' -and $item.status -ne 'pass'){$alert=$true}
    }
    $fresh=@()
    if($report.mode -eq 'browser-network'){$fresh=$script:onlineRows}
    elseif($report.mode -eq 'proxy-egress'){$fresh=$script:proxyRows}
    if($alert -or ($fresh.Count -and $rows['public-egress'].status -ne 'pass')){
        foreach($id in $script:egressCache.Keys){$script:expiredRows[$id]='网络状态改变或出口未通过复核，上次结果已失效。'}
        $script:egressCache.Clear()
    }
    $now=[DateTimeOffset]::UtcNow
    foreach($id in $script:onlineRows){
        $item=$rows[$id]
        if(-not $item){throw 'Missing egress item'}
        $bound=($item.confirmationKey -is [string] -and $item.confirmationKey -cmatch '\A[a-f0-9]{64}\z')
        if($id -in $fresh){
            $script:egressCache.Remove($id)
            $script:expiredRows.Remove($id)
            $source=if($id -in $script:browserRows){'browser-probe'}else{'egress'}
            if($item.automated -isnot [bool] -or -not $item.automated -or $item.source -ne $source){throw 'Missing probe result'}
            if(-not $bound){
                if($item.status -eq 'pass'){throw 'Unbound probe result'}
                continue
            }
            $script:egressCache[$id]=@{
                stamp=[DateTimeOffset]$report.generatedAt;country=$script:egressCountry
                lifetime=if($script:scheduledDeep -and $report.mode -eq 'browser-network'){360}else{180}
                profile=$report.profileId;port=$report.proxyPort;owner=$report.listenerPid
                item=$item.PSObject.Copy()
            }
            continue
        }
        $past=$script:egressCache[$id]
        if(-not $past){continue}
        $seconds=($now-$past.stamp).TotalSeconds
        if(-not $bound -or $seconds -lt -5 -or $seconds -ge $past.lifetime -or $past.country -ne $script:egressCountry -or
            $past.profile -cne $report.profileId -or $past.port -ne $report.proxyPort -or $past.owner -ne $report.listenerPid -or
            $item.confirmationKey -cne $past.item.confirmationKey -or $item.status -in 'risk','review'){
            $script:egressCache.Remove($id)
            $script:expiredRows[$id]='上次检测已过期，或当前配置与检测时不同。'
            continue
        }
        foreach($field in 'status','automated','source','summary','evidence','remediation'){$item.$field=$past.item.$field}
    }
}

function Edit-DevicePreset($sender,[bool]$remove){
    if($SelfTest -or $ConfigPath -or $script:auditRunning -or $script:presetPrompt -or -not $script:latestReport){return}
    $owner=[Windows.Window]::GetWindow($sender)
    $script:presetPrompt=$true
    try{
        $settings=if($remove){Read-ClaudeDevicePreset}else{Get-ClaudeDeviceSettings}
        if(-not $settings.TimeZoneId -or -not @($settings.Languages | Where-Object {$_}).Count){
            throw 'Missing device settings'
        }
        $details="时区  $($settings.TimeZoneId)`n语言  $($settings.Languages -join '、')"
        $question=if($remove){
            "清除以下本机预设？清除后，这两项将只显示当前值。"
        }else{
            "将以下当前设置保存为本机预设？以后会按这些值核对，原有预设会被替换。"
        }
        $message="$question`n`n$details`n`n只影响安心灯的检查标准，Windows 的语言和时区保持不变。"
        if([Windows.MessageBox]::Show($owner,$message,'语言与时区预设','YesNo','Question','No') -ne 'Yes'){return}
        if($remove){$null=Remove-ClaudeDevicePreset}else{$null=Save-ClaudeDevicePreset -Settings $settings}
    }catch{
        [Windows.MessageBox]::Show($owner,'未能读取或更新本机预设，请检查语言、时区和本地文件访问权限后重试。','语言与时区预设','OK','Warning')|Out-Null
        return
    }finally{$script:presetPrompt=$false}
    Run-Audit
}

function Add-DevicePresetControls($body){
    $saved=$null
    $failed=$false
    if(-not $SelfTest -and -not $ConfigPath){
        try{$saved=Read-ClaudeDevicePreset}catch{$failed=$true}
    }
    $line=New-Object Windows.Controls.WrapPanel; $line.Margin='0,9,0,3'
    $save=New-DashboardButton; $save.Content='用当前语言和时区作预设'; $save.Background=Get-Brush '#6256DC'
    $remove=New-DashboardButton; $remove.Content='清除本机预设'; $remove.Background=Get-Brush '#344257'
    foreach($control in $save,$remove){
        $control.Padding='12,5'; $control.Margin='0,0,10,4'; $control.Foreground='White'; $control.BorderThickness=0
        $control.IsEnabled=(-not $script:auditRunning -and -not $ConfigPath)
        $line.Children.Add($control)|Out-Null
    }
    $save.Add_Click({param($sender,$eventArgs) Edit-DevicePreset $sender $false})
    $remove.IsEnabled=$remove.IsEnabled -and $null -ne $saved
    $remove.Add_Click({param($sender,$eventArgs) Edit-DevicePreset $sender $true})
    $body.Children.Add($line)|Out-Null
    $note=New-Object Windows.Controls.TextBlock; $note.TextWrapping='Wrap'; $note.FontSize=12
    $note.Foreground=Get-Brush '#B6C5DA'; $note.Margin='0,0,0,3'
    $note.Text=if($ConfigPath){'正在使用指定配置文件，本机预设已停用。'}
        elseif($failed){'未能读取本机预设，请检查本地文件访问权限。'}
        elseif($saved){"本机预设  $($saved.TimeZoneId) · $($saved.Languages -join '、')"}
        else{'尚无可清除的预设。保存预设仅用于日后对比，不会更改 Windows 设置。'}
    $body.Children.Add($note)|Out-Null
    if($SelfTest){$script:testDeviceControls=@{save=$save;remove=$remove}}
}

$script:nextSteps=@{
    'proxy-listener'='打开 DigiLink 并连接，核对本机端口后点「重新检查」。'
    'windows-firewall'='在 Windows 安全中心核对防火墙是否开启。'
    'firewall-coverage'='核对当前 Firefox 程序路径及 IPv4、IPv6 防火墙规则。'
    'firefox-connections'='暂时关闭 Claude，核对 Firefox 的非回环连接和代理配置。'
    'firefox-profile'='从专用入口打开 Firefox，核对 ClaudeSafe 配置文件夹。'
    'default-browser'='先核对 ClaudeSafe 专用入口指向的程序和配置。'
    'firefox-proxy-guard'='核对专用 Firefox 的代理端口和例外列表。'
    'firefox-dns-guard'='核对专用 Firefox 的 DNS 与预取设置。'
    'firefox-update'='核对新版 Firefox 的程序路径、签名及防火墙规则。'
    'webrtc-runtime'='先完成专用配置与防火墙核对，再点「重新检查」。'
    'webrtc'='核对 ClaudeSafe 的 WebRTC 设置，重启专用 Firefox 后复查。'
    'proxy-extensions'='在专用 Firefox 的扩展管理中核对代理权限。'
    'proxy-layers'='核对 Windows 系统代理、自动配置和环境变量是否符合预期。'
    'proxy-bypass'='查看代理例外列表，核对哪些地址会绕过代理。'
    'ipv6-local'='核对本机 IPv6 设置，按需用「Firefox 深度检测」查实际出口。'
    'external-handler'='在 Windows 默认应用中核对 HTTP 和 HTTPS 链接的打开方式。'
    'firefox-default-profile'='在 Firefox 打开 about:profiles，核对默认配置。'
    'external-link-test'='点「打开本机测试链接」，核对实际打开的浏览器与配置。'
    'firefox-language'='在 Firefox 设置的「常规 → 语言」中核对语言。'
    'update-baseline'='核对更新后的程序、代理端口和防火墙，再重新检查。'
    'upstream-loss-test'='关闭 Claude 后，单独核对本机端口仍在但上游中断时能否直连。'
    'kill-switch'='保存工作并关闭 Claude 后，点主界面「断线实测」。'
    'dns-disconnect-test'='点「断线实测」核对 DNS 记录。仅凭网页打不开无法判定。'
    'account-review'='由本人核对账号和付款资料，不要提供密码或账单。'
    'connectors'='核对 Claude 中的连接器和授权范围。'
    'firewall-5157'='核对 Windows 安全日志读取权限。无记录时用「断线实测」验证。'
    'clock-sync'='在 Windows 的「日期和时间」中核对上次同步时间。'
}

function Get-ActionHint($check){
    if($check.id -eq 'windows-location' -and -not $check.automated){return '核对「定位服务」总开关，已关闭可在详情勾选。'}
    if($check.id -eq 'disconnect-close'){return '打开「断线自动关窗」，核对当前专用窗口的监控状态。'}
    if($check.id -in $script:onlineRows){
        if($check.status -in 'risk','review'){
            if($check.id -eq 'dns-egress'){return '核对 DNS 解析器及其地区，差异本身不能证明泄漏。'}
            return '核对当前节点和预期地区，确认后重新检测出口。'
        }
        if($script:browserAuto -and $autoRefresh.IsChecked -and -not $script:testProcess){
            if($check.source -in 'egress','browser-probe'){return '本轮未能确认，下一轮自动重试。可在「公网出口」立即复查。'}
            return '已开启每 5 分钟深测，等待下一轮。'
        }
        if($check.id -in $script:browserRows){return '到「公网出口」点「Firefox 深度检测」。'}
        return '到「公网出口」选择地区，点「Cloudflare 检查一次」。'
    }
    if($script:nextSteps.ContainsKey($check.id)){return $script:nextSteps[$check.id]}
    if($check.remediation){return [string]$check.remediation}
    return '请核对当前设置和读取权限，再点「重新检查」。'
}

function Get-UnverifiedReason($check){
    if($check.id -in $script:onlineRows){
        if($script:expiredRows.ContainsKey($check.id)){return $script:expiredRows[$check.id]}
        if($check.source -notin 'egress','browser-probe'){
            if($check.id -in $script:browserRows){return '尚无有效的 Firefox 深度检测结果。普通复查不会访问这些网站。'}
            return '尚无有效的公网检测结果。普通复查不会查询公网出口。'
        }
    }
    if($check.source -eq 'probe' -and $check.summary){return $check.summary}
    if($check.id -in 'kill-switch','dns-disconnect-test' -and $check.summary){return $check.summary}
    switch($check.id){
        'external-link-test'{return '默认应用和默认配置无法证明外部链接实际打开了哪个窗口。'}
        'upstream-loss-test'{return '联网检测能看线路现在是否可用。要验证线路中断时能否绕过代理，还需要一次独立测试。'}
        'kill-switch'{return '当前环境没有有效的断线实测结果。普通复查不会断开连接。'}
        'dns-disconnect-test'{return '尚无有效的断线 DNS 记录。浏览器配置只能说明设置情况。'}
    }
    if($check.summary){return $check.summary}
    if(-not $check.automated){return '本机无法代为确认，需本人核对。'}
    return '本轮未取得足够的检查结果，无法判定。'
}

function Get-FirstConcern($items){
    $priority=@('proxy-listener','windows-firewall','firewall-coverage','firefox-connections',
        'default-browser','firefox-profile','firefox-proxy-guard','firefox-dns-guard','webrtc','firefox-update',
        'proxy-upstream','public-egress','kill-switch','dns-disconnect-test','upstream-loss-test','external-link-test')
    $best=$null; $score=1000
    foreach($item in $items){
        if($item.status -notin 'risk','review','unknown'){continue}
        $rank=if($item.status -eq 'risk'){0}elseif($item.status -eq 'review'){100}elseif($item.blocking){200}else{300}
        $index=[Array]::IndexOf($priority,[string]$item.id)
        $rank+=if($index -lt 0){90}else{$index}
        if($rank -lt $score){$score=$rank; $best=$item}
    }
    return $best
}

function Add-DetailCard($panel,$check){
    $border=New-Object Windows.Controls.Border; $border.Background=Get-Brush '#1B222D'; $border.CornerRadius=8; $border.Padding=12; $border.Margin='0,0,0,9'
    $border.Tag=$check.id
    $body=New-Object Windows.Controls.StackPanel; $border.Child=$body
    $label=if(-not $check.automated -and $check.status -eq 'pass'){'人工确认'}elseif($check.source -eq 'probe' -and $check.status -eq 'pass'){'断线实测'}elseif($check.blocking -and $check.status -eq 'unknown'){'关键项未验证'}else{$labels[$check.status]}
    if($check.id -eq 'public-egress' -and $check.source -eq 'egress' -and $check.status -eq 'pass'){$label='地区匹配'}
    if($check.source -eq 'browser-probe' -and $check.status -eq 'pass'){$label='Firefox 实测通过'}
    if($check.status -eq 'unknown' -and -not $check.blocking){
        if($script:expiredRows.ContainsKey($check.id)){$label='结果已失效'}
        elseif($check.id -in $script:onlineRows){
            $label=if($check.source -in 'egress','browser-probe'){'本轮未确认'}
                elseif($script:browserAuto -and $autoRefresh.IsChecked){'等待自动检测'}
                else{'待联网检测'}
        }
        elseif(-not $check.automated){$label='待本人核对'}
    }
    $heading=New-Object Windows.Controls.TextBlock; $heading.Text="$label · $($check.title)"; $heading.FontSize=16; $heading.FontWeight='SemiBold'; $heading.Foreground=Get-Brush $colors[$check.status]; $heading.TextWrapping='Wrap'; $body.Children.Add($heading)|Out-Null
    $desc=New-Object Windows.Controls.TextBlock; $desc.Text=$check.summary; $desc.TextWrapping='Wrap'; $desc.Margin='0,4,0,3'; $desc.Foreground=Get-Brush '#D7DCE3'; $body.Children.Add($desc)|Out-Null
    if($check.status -eq 'unknown'){$desc.Text=Get-UnverifiedReason $check}
    if($check.id -eq 'windows-location' -and -not $check.automated -and $check.status -eq 'pass'){
        $desc.Text='你已确认 Windows「定位服务」总开关为关。其他应用和网站权限单独检查。'
    }
    if($check.id -eq 'webrtc-runtime'){
        $desc.Text+="`n本地 WebRTC 运行检查使用临时隔离的 Firefox 加载专用设置，不使用已登录的窗口。"
    }
    if($script:egressCache.ContainsKey($check.id)){
        $checkedAt=$script:egressCache[$check.id].stamp.ToLocalTime().ToString('HH:mm:ss')
        $desc.Text+="  ·  检测时间 $checkedAt"
    }
    $evidence=@($check.evidence)
    if($evidence.Count){
        $shown=@($evidence | Select-Object -First 4)
        if($evidence.Count -gt 4){$shown += "……另有 $($evidence.Count-4) 条技术记录"}
        $ev=New-Object Windows.Controls.TextBlock; $ev.Text=($shown -join "`n"); $ev.TextWrapping='Wrap'; $ev.FontFamily='Consolas'; $ev.FontSize=11; $ev.Foreground=Get-Brush '#8FA0B5'; $body.Children.Add($ev)|Out-Null
    }
    $tip=New-Object Windows.Controls.TextBlock; $tip.Text="建议：$($check.remediation)"; $tip.TextWrapping='Wrap'; $tip.Margin='0,6,0,0'; $tip.Foreground=Get-Brush '#AEB7C4'; $body.Children.Add($tip)|Out-Null
    if($check.status -eq 'unknown'){
        $tip.Text='下一步  '+(Get-ActionHint $check)
        $tip.Foreground=Get-Brush '#BDDAFF'
        if($check.remediation -and $check.remediation -ne (Get-ActionHint $check)){$tip.ToolTip=$check.remediation}
    }
    if($check.id -eq 'windows-location' -and -not $check.automated){
        $tip.Text=if($check.status -eq 'pass'){'如果重新开启了定位服务，请取消勾选。'}else{$check.remediation}
    }
    if($check.id -eq 'public-egress'){Add-EgressControls $body}
    if($check.id -eq 'disconnect-close'){Add-WatchControls $body}
    if($check.id -eq 'timezone'){Add-DevicePresetControls $body}
    if($script:latestReport.chatOnly -and $check.status -eq 'na'){
        $heading.Foreground=Get-Brush $script:skipColor
        $heading.Text="按需 · 已跳过  $($check.title)"
        if(-not $desc.Text){$desc.Text='仅使用网页聊天时跳过此项目。'}
        $tip.Text='需要核对时，回到完整界面，取消勾选「只用网页聊天」。'
        $panel.Children.Add($border)|Out-Null
        return
    }
    if($check.id -eq 'external-link-test'){Add-ExternalLinkControls $body}
    if(-not $check.automated){
        $confirm=New-Object Windows.Controls.CheckBox; $confirm.IsChecked=($check.status -eq 'pass'); $confirm.Margin='0,10,0,0'; $confirm.Foreground=Get-Brush '#D7DCE3'
        $confirmText=New-Object Windows.Controls.TextBlock; $confirmText.Text="我已人工核对并确认：$($check.remediation)"; $confirmText.TextWrapping='Wrap'; $confirm.Content=$confirmText
        if($check.id -eq 'windows-location'){$confirmText.Text='我已在 Windows 设置中确认「定位服务」总开关为关'}
        $eligible=Test-ClaudeConfirmationEligible $script:latestReport $check
        $confirm.IsEnabled=$eligible -and -not $script:auditRunning
        $confirm.Tag=$check
        $confirm.Add_Click({
            param($sender,$eventArgs)
            if(-not $script:latestReport -or $script:auditRunning){Update-DetailPanel;return}
            try{
                Set-ClaudeSafetyConfirmation $script:latestReport $script:manualState $sender.Tag ($sender.IsChecked -eq $true)
                $script:stateMessage=''
                Save-CurrentConfirmations
            }catch{$script:stateMessage='本轮结果已更新，请重新核对。'}
            Update-FullDashboard; Update-FloatingWindow; Update-DetailPanel
        })
        $body.Children.Add($confirm)|Out-Null
        $record=$script:manualState.entries[$check.id]
        $life=Get-ClaudeConfirmationLifetime $check
        $note=if(-not $eligible){'当前缺少必要的环境信息，暂不能确认。请先解决相关问题并复查。'}
        elseif($check.id -eq 'upstream-loss-test'){
            if($record){
                $when=[DateTimeOffset]::FromUnixTimeSeconds($record.utc).ToLocalTime()
                "上次人工核对 $($when.ToString('yyyy-MM-dd HH:mm'))，只代表当时环境。切换节点或模式后请撤销并重测。"
            }else{'只在首次使用和环境改变后核对。没有实际测过请留空。'}
        }
        elseif($record){
            $when=[DateTimeOffset]::FromUnixTimeSeconds($record.utc).ToLocalTime()
            "人工核对于 $($when.ToString('MM-dd HH:mm'))，最晚 $($when.AddSeconds($life).ToString('MM-dd HH:mm')) 失效。可取消。"
        }else{
            $duration=if($life -eq 86400){'24 小时'}else{'30 天'}
            "此项仅在本机记录人工确认，最长有效期 $duration。环境改变请重新核对。"
        }
        $savedNote=New-Object Windows.Controls.TextBlock; $savedNote.Text=$note; $savedNote.TextWrapping='Wrap'; $savedNote.FontSize=11; $savedNote.Margin='20,3,0,0'; $savedNote.Foreground=Get-Brush '#AEB7C4'; $body.Children.Add($savedNote)|Out-Null
    }
    $panel.Children.Add($border)|Out-Null
}

function Update-DetailPanel {
    if(-not $script:detailPanel){return}
    $script:detailPanel.Children.Clear()
    if(-not $script:latestReport -or $script:stateMessage -or $script:auditRunning){
        $notice=New-Object Windows.Controls.TextBlock
        $notice.Foreground=Get-Brush '#AEB7C4'; $notice.TextWrapping='Wrap'; $notice.Margin='0,0,0,10'
        $notice.Text=if(-not $script:latestReport){$script:auditMessage}elseif($script:auditRunning){'复查中，当前显示上次结果。'}else{$script:stateMessage}
        $script:detailPanel.Children.Add($notice)|Out-Null
    }
    if(-not $script:latestReport){return}
    $items=@($script:latestReport.checks | Where-Object category -eq $script:detailCategory)
    foreach($item in @($items | Sort-Object @{Expression={if($_.id -in 'public-egress','timezone'){-1}elseif($_.id -eq 'disconnect-close'){-0.5}elseif($_.id -eq 'windows-location' -and -not $_.automated){1.5}else{switch($_.status){'risk'{0};'review'{1};'unknown'{2};'pass'{3};'info'{4};default{5}}}}})){Add-DetailCard $script:detailPanel $item}
}

function Show-CategoryDetails([string]$category){
    $detail=New-Object Windows.Window
    $detail.Title="$($categoryNames[$category]) · 详细项目"
    $detail.Width=760; $detail.Height=650; $detail.MinWidth=620; $detail.MinHeight=460
    $detail.Background=Get-Brush '#11151C'; $detail.WindowStartupLocation='CenterOwner'; $detail.Owner=$window
    $detailRoot=New-Object Windows.Controls.DockPanel; $detailRoot.Margin='18'; $detail.Content=$detailRoot
    $detailTitle=New-Object Windows.Controls.TextBlock; $detailTitle.Text="$($categoryNames[$category]) · 详细项目"; $detailTitle.FontSize=24; $detailTitle.FontWeight='SemiBold'; $detailTitle.Foreground='White'; $detailTitle.Margin='0,0,0,12'; [Windows.Controls.DockPanel]::SetDock($detailTitle,'Top'); $detailRoot.Children.Add($detailTitle)|Out-Null
    $detailScroll=New-Object Windows.Controls.ScrollViewer; $detailScroll.VerticalScrollBarVisibility='Auto'; $detailScroll.HorizontalScrollBarVisibility='Disabled'; $detailRoot.Children.Add($detailScroll)|Out-Null
    $script:detailPanel=New-Object Windows.Controls.StackPanel; $detailScroll.Content=$script:detailPanel
    $script:detailCategory=$category
    try{Update-DetailPanel; $detail.ShowDialog()|Out-Null}
    finally{$script:detailPanel=$null; $script:detailCategory=$null}
}

function Add-CategoryCard([string]$category,$items){
    $risk=@($items | Where-Object status -eq 'risk').Count
    $review=@($items | Where-Object status -eq 'review').Count
    $pass=@($items | Where-Object {$_.status -eq 'pass' -and $_.automated}).Count
    $confirmed=@($items | Where-Object {$_.status -eq 'pass' -and -not $_.automated}).Count
    $info=@($items | Where-Object status -eq 'info').Count
    $na=@($items | Where-Object status -eq 'na').Count
    $manual=@($items | Where-Object {$_.automated -eq $false -and $_.status -eq 'unknown'}).Count
    $indeterminate=@($items | Where-Object {$_.automated -and $_.status -eq 'unknown'}).Count
    $action=$risk+$review
    $lampStatus=Get-LampStatus $items
    $badgeLabel=if($lampStatus -eq 'risk'){'红灯 · 需要处理'}elseif($lampStatus -eq 'pass' -and $confirmed){'绿灯 · 含人工确认'}elseif($lampStatus -eq 'pass'){'绿灯 · 已验证'}elseif($na -eq $items.Count){'灰灯 · 不适用'}else{'灰灯 · 尚未验证'}
    $badgeColor=$lampColors[$lampStatus]
    $resultText=if($action){"发现 $action 项需要处理"}elseif($manual){"有 $manual 项待人工核对"}elseif($indeterminate){"有 $indeterminate 项无法确定"}elseif($confirmed){"含 $confirmed 项人工确认，详情可查有效期"}elseif($pass){'已检查的项目有明确通过证据'}elseif($na -eq $items.Count){'当前环境不使用此功能'}else{'仅完成状态盘点，不作安全结论'}
    $concern=Get-FirstConcern $items
    $session=$items | Where-Object id -eq 'firefox-session'
    if($concern){
        $resultText="$($concern.title) · $(Get-ActionHint $concern)"
    }elseif($session){$resultText=$session.summary}

    $border=New-Object Windows.Controls.Border; $border.Background=Get-Brush '#1B222D'; $border.CornerRadius=9; $border.Padding='12,8'; $border.Margin='0,0,8,8'
    $body=New-Object Windows.Controls.StackPanel; $border.Child=$body
    $top=New-Object Windows.Controls.DockPanel; $body.Children.Add($top)|Out-Null
    $badge=New-Object Windows.Controls.Border; $badge.Background=Get-Brush $badgeColor; $badge.CornerRadius=10; $badge.Padding='8,3'; $badge.HorizontalAlignment='Right'; [Windows.Controls.DockPanel]::SetDock($badge,'Right'); $top.Children.Add($badge)|Out-Null
    $badgeText=New-Object Windows.Controls.TextBlock; $badgeText.Text=$badgeLabel; $badgeText.Foreground='White'; $badgeText.FontWeight='Bold'; $badge.Child=$badgeText
    $heading=New-Object Windows.Controls.TextBlock; $heading.Text=$categoryNames[$category]; $heading.FontSize=19; $heading.FontWeight='SemiBold'; $heading.Foreground='White'; $top.Children.Add($heading)|Out-Null
    $heading.ToolTip=$categoryHints[$category]
    $hint=New-Object Windows.Controls.TextBlock; $hint.Text=$categoryHints[$category]; $hint.TextTrimming='CharacterEllipsis'; $hint.Margin='0,3,0,2'; $hint.Foreground=Get-Brush '#AEB7C4'; $body.Children.Add($hint)|Out-Null
    if($cards.ActualHeight -lt 118*$cards.Rows){$hint.Visibility='Collapsed'}
    $result=New-Object Windows.Controls.TextBlock; $result.Text=$resultText; $result.TextTrimming='CharacterEllipsis'; $result.Margin='0,3'; $result.ToolTip=$resultText; $result.Foreground=Get-Brush $(if($action){$badgeColor}else{'#D7DCE3'}); $body.Children.Add($result)|Out-Null
    $bottom=New-Object Windows.Controls.DockPanel; $body.Children.Add($bottom)|Out-Null
    $button=New-DashboardButton; $button.Content='查看详情'; $button.Tag=$category; $button.Margin='6,0,0,0'; $button.Padding='10,3'; $button.Background=Get-Brush '#2A3442'; $button.Foreground='White'; $button.BorderThickness=0
    $button.Add_Click({param($sender,$eventArgs) Show-CategoryDetails ([string]$sender.Tag)})
    [Windows.Controls.DockPanel]::SetDock($button,'Right'); $bottom.Children.Add($button)|Out-Null
    $counts=New-Object Windows.Controls.TextBlock; $counts.Text="自动 $pass · 人工 $confirmed · 待核 $manual · 未知 $indeterminate · 说明 $info · 不适用 $na"; $counts.FontSize=11; $counts.TextTrimming='CharacterEllipsis'; $counts.ToolTip=$counts.Text; $counts.VerticalAlignment='Center'; $counts.Foreground=Get-Brush '#AEB7C4'; $bottom.Children.Add($counts)|Out-Null
    $border.Tag=$hint
    $cards.Children.Add($border)|Out-Null
}

function Update-FullDashboard {
    $cards.Children.Clear()
    $online=Get-OnlineNotice
    $subtitle.Text=if($script:lightPreferences.chatOnly){
        if($online){"网页聊天 · $online"}else{'仅检查设备、浏览器、网络和隐私'}
    }elseif($online){$online}else{'绿灯有证据，红灯需处理，灰灯未知或不适用'}
    $subtitle.ToolTip=$subtitle.Text
    if(-not $script:latestReport){
        $summary.Text=$script:auditMessage
        $summary.Foreground=Get-Brush '#AEB7C4'
        return
    }
    $report=$script:latestReport
    $stamp=([datetime]$report.generatedAt).ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss')
    $red=$report.counts.review+$report.counts.risk
    $concern=Get-FirstConcern $report.checks
    $readinessText=if($script:watchAlert){$script:watchAlert}
        elseif($script:auditRunning){'复查中，当前显示上次结果。'}
        elseif($concern){
            $lead=if($red -or $report.readiness -eq 'hold'){'暂缓使用'}else{'待核对'}
            "$lead · $($categoryNames[$concern.category]) → $($concern.title)  $(Get-ActionHint $concern)"
        }else{'已核对适用项目，详情可查证据来源。'}
    $summary.Text="$readinessText $($script:stateMessage)`n自动通过 $($report.counts.pass) · 人工确认 $($report.counts.confirmed) · 待核对 $($report.counts.manual) · 无法确定 $($report.counts.indeterminate) · 需处理 $red   |   $stamp"
    $hasGray=$false
    foreach($category in $script:visibleCategories){
        $items=@($report.checks | Where-Object category -eq $category)
        if((Get-LampStatus $items) -eq 'unknown'){$hasGray=$true}
        Add-CategoryCard $category $items
    }
    $summary.Foreground=Get-Brush $(if($red){$lampColors.risk}elseif($hasGray -or $script:auditRunning -or $report.readiness -ne 'proceed-with-limits' -or $script:stateMessage){'#AEB7C4'}else{$lampColors.pass})
}

function Show-FullDashboard {
    Update-FullDashboard
    if(-not $window.IsVisible){$window.Show()}
    if($window.WindowState -eq 'Minimized'){$window.WindowState='Normal'}
    $window.Activate()|Out-Null
}

# Floating window shown by default.
$floating=New-Object Windows.Window
$script:floatingWindow=$floating
$floating.Title='Claude 安心灯'
$floating.SizeToContent='Height'
$floating.WindowStyle='None'; $floating.ResizeMode='NoResize'; $floating.AllowsTransparency=$true
$floating.Background=[Windows.Media.Brushes]::Transparent; $floating.Topmost=$true; $floating.ShowInTaskbar=$false
$floating.WindowStartupLocation='Manual'

$shell=New-Object Windows.Controls.Border
$shell.Background=Get-Brush '#F211151C'; $shell.BorderBrush=Get-Brush '#445064'; $shell.BorderThickness=1
$shell.CornerRadius=14; $shell.Padding='10,7'; $floating.Content=$shell
$shadow=New-Object Windows.Media.Effects.DropShadowEffect; $shadow.BlurRadius=20; $shadow.ShadowDepth=4; $shadow.Opacity=.45; $shadow.Color=[Windows.Media.Colors]::Black; $shell.Effect=$shadow
$floatRoot=New-Object Windows.Controls.StackPanel; $shell.Child=$floatRoot

$floatHeader=New-Object Windows.Controls.DockPanel; $floatRoot.Children.Add($floatHeader)|Out-Null
$floatActions=New-Object Windows.Controls.StackPanel; $floatActions.Orientation='Horizontal'; [Windows.Controls.DockPanel]::SetDock($floatActions,'Right'); $floatHeader.Children.Add($floatActions)|Out-Null
$floatRefresh=New-DashboardButton; $floatRefresh.Content='↻'; $floatRefresh.ToolTip='立即重新检查'; $floatRefresh.Width=24; $floatRefresh.Height=22; $floatRefresh.Margin='3,0,0,0'; $floatRefresh.Background=Get-Brush '#2A3442'; $floatRefresh.Foreground='White'; $floatRefresh.BorderThickness=0; $floatActions.Children.Add($floatRefresh)|Out-Null
$openFull=New-DashboardButton; $openFull.Content='详情'; $openFull.ToolTip='打开完整检查界面'; $openFull.Padding='8,2'; $openFull.Margin='3,0,0,0'; $openFull.Background=Get-Brush '#6256DC'; $openFull.Foreground='White'; $openFull.BorderThickness=0; $floatActions.Children.Add($openFull)|Out-Null
$closeFloat=New-DashboardButton; $closeFloat.Content='×'; $closeFloat.ToolTip='关闭安心灯'; $closeFloat.Width=24; $closeFloat.Height=22; $closeFloat.Margin='3,0,0,0'; $closeFloat.Background=Get-Brush '#2A3442'; $closeFloat.Foreground='White'; $closeFloat.BorderThickness=0; $floatActions.Children.Add($closeFloat)|Out-Null

$dragArea=New-Object Windows.Controls.StackPanel; $dragArea.Orientation='Horizontal'; $dragArea.Cursor='SizeAll'; $dragArea.Background=[Windows.Media.Brushes]::Transparent; $dragArea.ToolTip='按住这里可移动悬浮窗；双击打开完整界面'; $floatHeader.Children.Add($dragArea)|Out-Null
$overallDot=New-Object Windows.Shapes.Ellipse; $overallDot.Width=11; $overallDot.Height=11; $overallDot.Fill=Get-Brush $lampColors.unknown; $overallDot.Margin='0,3,6,0'; $dragArea.Children.Add($overallDot)|Out-Null
$floatTitle=New-Object Windows.Controls.TextBlock; $floatTitle.Text='Claude 安心灯'; $floatTitle.FontSize=15; $floatTitle.FontWeight='SemiBold'; $floatTitle.Foreground='White'; $dragArea.Children.Add($floatTitle)|Out-Null
$floatState=New-Object Windows.Controls.TextBlock; $floatState.Text='检查中…'; $floatState.Margin='7,2,0,0'; $floatState.FontSize=11; $floatState.Foreground=Get-Brush '#AEB7C4'; $dragArea.Children.Add($floatState)|Out-Null

$row=New-Object Windows.Controls.DockPanel; $floatRoot.Children.Add($row)|Out-Null
$grip=New-Object Windows.Controls.TextBlock; $grip.Text='⠿'; $grip.FontSize=16; $grip.Foreground=Get-Brush '#AEB7C4'
$grip.VerticalAlignment='Center'; $grip.Padding='1,0,4,0'; $grip.Cursor='SizeAll'; $grip.ToolTip='按住拖动，双击展开'
$grip.Visibility='Collapsed'; $row.Children.Add($grip)|Out-Null
$expand=New-DashboardButton; $expand.Content='＋'; $expand.Width=20; $expand.Height=20; $expand.ToolTip='展开安心灯'
$expand.Foreground='White'; $expand.Background=Get-Brush '#2A3442'; $expand.BorderThickness=0; $expand.Visibility='Collapsed'
[Windows.Controls.DockPanel]::SetDock($expand,'Right'); $row.Children.Add($expand)|Out-Null
$lampGrid=New-Object Windows.Controls.Primitives.UniformGrid; $lampGrid.Rows=1; $row.Children.Add($lampGrid)|Out-Null
foreach($category in $categoryOrder){
    $button=New-DashboardButton; $button.Tag=$category; $button.Background=[Windows.Media.Brushes]::Transparent; $button.BorderThickness=0; $button.Padding='1'; $button.Cursor='Hand'
    $stack=New-Object Windows.Controls.StackPanel; $button.Content=$stack
    $dot=New-Object Windows.Shapes.Ellipse; $dot.Width=13; $dot.Height=13; $dot.HorizontalAlignment='Center'; $dot.Fill=Get-Brush $lampColors.unknown; $stack.Children.Add($dot)|Out-Null
    $text=New-Object Windows.Controls.TextBlock; $text.Text=$categoryShort[$category]; $text.HorizontalAlignment='Center'; $text.Margin='0,2,0,0'; $text.FontSize=10; $text.Foreground=Get-Brush '#D7DCE3'; $stack.Children.Add($text)|Out-Null
    $button.ToolTip="$($categoryNames[$category])：等待检查。点击打开完整界面。"
    $button.Add_Click({Show-FullDashboard})
    $script:lights[$category]=[pscustomobject]@{Button=$button;Dot=$dot;Label=$text}
}

function Save-LightPreferences {
    if($SelfTest){return}
    if($floating.IsVisible){
        $script:lightPreferences.left=[int]$floating.Left
        $script:lightPreferences.top=[int]$floating.Top
    }
    try{Write-ClaudePrivateState $script:lightPath $script:lightPreferences}
    catch{
        $historyButton.ToolTip='未能保存本机偏好或灯色记录。'
        $script:stateMessage='本机偏好未保存，请在下次启动时核对自动联网开关。'
    }
}

function Set-DashboardScope {
    $chat=$script:lightPreferences.chatOnly
    $script:visibleCategories=if($chat){$script:chatCategories}else{$categoryOrder}
    $lampGrid.Children.Clear()
    $lampGrid.Columns=$script:visibleCategories.Count
    foreach($category in $script:visibleCategories){
        $lampGrid.Children.Add($script:lights[$category].Button)|Out-Null
    }
    $overallDot.Visibility=if($chat){'Collapsed'}else{'Visible'}
    $cards.Rows=[math]::Ceiling($script:visibleCategories.Count/$cards.Columns)
    $window.MinHeight=if($chat){452}else{588}
    $height=if($chat){500.0}else{758.0}
    $window.Height=[math]::Min($height,[Windows.SystemParameters]::WorkArea.Height)
    Set-LightLayout
}

function Set-LightLayout {
    $small=$script:lightPreferences.compact -and -not $script:watchAlert
    $main=if($small){'Collapsed'}else{'Visible'}
    $extra=if($small){'Visible'}else{'Collapsed'}
    $floatHeader.Visibility=$main
    $grip.Visibility=$extra; $expand.Visibility=$extra
    $lampGrid.Margin=if($small){'0'}else{'0,6,0,0'}
    $floating.Width=if($script:lightPreferences.chatOnly){
        if($small){152}else{310}
    }elseif($small){218}else{445}
    foreach($lamp in $script:lights.Values){$lamp.Label.Visibility=$main}
    if(-not $floating.IsVisible){return}
    $floating.UpdateLayout()
    $source=[Windows.PresentationSource]::FromVisual($floating)
    $scaleX=$source.CompositionTarget.TransformFromDevice.M11
    $scaleY=$source.CompositionTarget.TransformFromDevice.M22
    $areas=@(foreach($screen in ([Windows.Forms.Screen]::AllScreens | Sort-Object Primary -Descending)){
        $r=$screen.WorkingArea
        @{Left=$r.Left*$scaleX;Top=$r.Top*$scaleY;Right=$r.Right*$scaleX;Bottom=$r.Bottom*$scaleY}
    })
    $pos=Get-ClaudeLightBounds $areas $script:lightPreferences $floating.Width ([math]::Max($floating.ActualHeight,$floatRoot.ActualHeight+16))
    $floating.Left=$pos.left; $floating.Top=$pos.top
}

function Switch-LightLayout([bool]$small){
    $script:lightPreferences.compact=$small
    $compact.IsChecked=$small
    Set-LightLayout
    Save-LightPreferences
}

function Get-LightHistoryText {
    # Legacy entries always have seven positions. Never compare those indices to four-light entries.
    $history=@($script:lightPreferences.history | Where-Object {$_.lamps.Length -eq $script:visibleCategories.Count})
    $lines=@('仅显示当前模式的记录。灯色和时间只保存在本机。','')
    if(-not $history.Count){$lines+='暂无记录。'}
    for($i=0;$i -lt $history.Count;$i++){
        $entry=$history[$i]
        $time=[DateTimeOffset]::FromUnixTimeSeconds($entry.utc).ToLocalTime().ToString('MM-dd HH:mm:ss')
        $letters=$entry.lamps
        $changed=@(for($j=0;$j -lt $script:visibleCategories.Count;$j++){
            if($i+1 -ge $history.Count -or $letters[$j] -ne $history[$i+1].lamps[$j]){
                $color=switch($letters[$j]){'G'{'绿'};'R'{'红'};default{'灰'}}
                $categoryShort[$script:visibleCategories[$j]]+$color
            }
        })
        $totals=@('G','R','U' | ForEach-Object {[regex]::Matches($letters,$_).Count})
        $lines+="$time   绿 $($totals[0]) · 红 $($totals[1]) · 灰 $($totals[2])    $($changed -join '，')"
    }
    return $lines -join [Environment]::NewLine
}

function Show-LightHistory {
    $dialog=New-Object Windows.Window
    $dialog.Title='安心灯 · 灯色记录'; $dialog.Width=640; $dialog.Height=465
    $dialog.Owner=$window; $dialog.WindowStartupLocation='CenterOwner'; $dialog.Background=Get-Brush '#11151C'
    $scroller=New-Object Windows.Controls.ScrollViewer; $scroller.VerticalScrollBarVisibility='Auto'
    $block=New-Object Windows.Controls.TextBlock; $block.Margin='18'; $block.Foreground='White'; $block.FontSize=14
    $block.TextWrapping='Wrap'; $block.LineHeight=26
    $block.Text=Get-LightHistoryText
    $scroller.Content=$block; $dialog.Content=$scroller
    $dialog.ShowDialog()|Out-Null
}

function Update-FloatingWindow {
    if(-not $script:latestReport){
        $overallDot.Fill=Get-Brush $lampColors.unknown
        foreach($lamp in $script:lights.Values){
            $lamp.Dot.Fill=$overallDot.Fill
            $lamp.Button.ToolTip=$script:auditMessage
        }
        $floatState.Text=if($script:auditRunning){'检查中…'}else{'请点 ↻ 重试'}
        $floatState.ToolTip=$script:auditMessage
        $floatState.Foreground=Get-Brush '#AEB7C4'
        if(-not $script:auditRunning -and (Add-ClaudeLampHistory $script:lightPreferences ('U'*$script:visibleCategories.Count))){Save-LightPreferences}
        return
    }
    $red=0; $green=0; $gray=0; $signature=''
    foreach($category in $script:visibleCategories){
        $items=@($script:latestReport.checks | Where-Object category -eq $category)
        $status=Get-LampStatus $items
        if($status -eq 'risk'){$red++;$signature+='R'}elseif($status -eq 'pass'){$green++;$signature+='G'}else{$gray++;$signature+='U'}
        $lamp=$script:lights[$category]
        $lamp.Dot.Fill=Get-Brush $lampColors[$status]
        $manual=@($items | Where-Object {-not $_.automated -and $_.status -eq 'pass'}).Count
        $evidence=if($manual){"含 $manual 项人工确认。"}else{''}
        $lamp.Button.ToolTip="$($categoryNames[$category]) · $(Get-LampDescription $status)。$evidence"
        $session=$items | Where-Object id -eq 'firefox-session'
        if($session){$lamp.Button.ToolTip += "`n$($session.summary)"}
    }
    $overall=if($red){'risk'}elseif($gray -or -not $green){'unknown'}else{'pass'}
    $overallDot.Fill=Get-Brush $lampColors[$overall]
    $floatState.Text=if($script:lightPreferences.chatOnly){
        if($script:watchAlert){'代理异常'}elseif($script:auditRunning){'复查中…'}
        elseif($red){"$red 红 · 待处理"}elseif($gray){"$green 绿 · $gray 灰"}
        elseif($script:latestReport.counts.confirmed){"$green 绿 · 含人工"}else{"$green 个绿灯"}
    }elseif($script:watchAlert){'代理异常，请检查'}elseif($script:auditRunning){'复查中 · 上次结果'}elseif($red){"$red 个红灯，需要处理"}elseif($gray){"$green 个绿灯，$gray 个灰灯"}elseif($script:latestReport.counts.confirmed){"$green 个绿灯，含人工确认"}else{"$green 类均有通过证据"}
    $floatState.Foreground=Get-Brush $(if($script:auditRunning -and -not $script:watchAlert){'#AEB7C4'}else{$lampColors[$overall]})
    $stamp=([datetime]$script:latestReport.generatedAt).ToLocalTime().ToString('HH:mm:ss')
    $auto=if($autoRefresh.IsChecked){'每 60 秒复查'}else{'自动复查已暂停'}
    $floatState.ToolTip="最近更新 $stamp · $auto · 人工确认 $($script:latestReport.counts.confirmed) $(Get-OnlineNotice)"
    if(Add-ClaudeLampHistory $script:lightPreferences $signature){Save-LightPreferences}
}

function Update-AllViews {
    $chatOnlyBox.IsEnabled=(-not $script:auditRunning -and -not $script:testProcess -and -not $script:presetPrompt)
    $testButton.IsEnabled=($null -ne $script:latestReport -and -not $script:auditRunning -and
        -not $script:testProcess -and [IO.File]::Exists($script:probePath) -and
        @($script:latestReport.checks | Where-Object {$_.id -eq 'proxy-listener' -and $_.status -eq 'pass'}).Count -eq 1)
    Update-FloatingWindow
    Update-FullDashboard
    Update-DetailPanel
}

function Reset-AuditView([string]$message){
    $script:egressCache.Clear()
    $script:latestReport=$null
    $script:auditMessage=$message
    # Network evidence cannot survive a gap in observations.
    foreach($id in @('public-egress')+$script:disconnectRows){
        if($script:manualState.entries.ContainsKey($id)){
            $script:manualState.entries.Remove($id)
            $script:manualState.dirty=$true
            $script:manualState.expired=$true
        }
    }
    Save-CurrentConfirmations
    Update-AllViews
}

function Stop-AuditChild {
    if($script:process){
        # Only this dashboard's own short-lived collector can be stopped.
        try{if(-not $script:process.HasExited){$script:process.Kill()}}catch{}
        $script:process.Dispose()
        $script:process=$null
    }
    $script:stdout=$null; $script:stderr=$null
    $script:auditRunning=$false
    $refresh.IsEnabled=$true; $refresh.Content='重新检查'; $floatRefresh.IsEnabled=$true
}

function Get-OnlineArguments([bool]$Simple,[bool]$Deep,[string]$Country){
    if(-not $Simple -and -not $Deep){return ''}
    $arguments=''
    if($Simple){$arguments+=' -CheckEgress'}
    if($Deep){$arguments+=' -CheckBrowserNetwork'}
    if($Country){
        if($Country -cnotmatch '\A[A-Z]{2}\z'){throw 'Invalid region'}
        $arguments+=" -ExpectedCountry $Country"
    }
    return $arguments
}

function Get-ChatArgument {
    if($script:lightPreferences.chatOnly){return ' -ChatOnly'}
    return ''
}

function Set-ChatScope([bool]$enabled){
    if($script:auditRunning -or $script:testProcess -or $script:presetPrompt -or $script:shuttingDown){
        $chatOnlyBox.IsChecked=[bool]$script:lightPreferences.chatOnly
        return
    }
    if([bool]$script:lightPreferences.chatOnly -eq $enabled){return}
    $script:lightPreferences.chatOnly=$enabled
    $chatOnlyBox.IsChecked=$enabled
    # Preserve all personal confirmations. A scope change is not an outage.
    $script:latestReport=$null
    $script:egressCache.Clear()
    $script:expiredRows.Clear()
    Set-DashboardScope
    Save-LightPreferences
    if(-not $SelfTest){Run-Audit}
}

function Invoke-ScheduledAudit {
    if($SelfTest -or $script:shuttingDown){return}
    $now=$script:scheduleClock.Elapsed.TotalSeconds
    $mode=Get-ClaudeScheduledAudit -Now $now -LocalAt $script:localAt -DeepAt $script:deepAt `
        -Enabled:($autoRefresh.IsChecked -eq $true) -Busy:($script:auditRunning -or $script:presetPrompt) `
        -Testing:([bool]$script:testProcess) -Simple:$script:egressAuto -Deep:$script:browserAuto
    switch($mode){
        'local'  {Run-Audit}
        'simple' {Run-Audit -WithEgress}
        'deep'   {Run-Audit -WithBrowserNetwork -Scheduled}
    }
}

function New-ClaudeWorkerStartInfo {
    $start=[Diagnostics.ProcessStartInfo]::new()
    $start.FileName=Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
    $start.WindowStyle='Hidden'; $start.CreateNoWindow=$true; $start.UseShellExecute=$false
    # Let both collector and disconnect guide load their own Windows modules.
    $start.EnvironmentVariables.Remove('PSModulePath')
    return $start
}

function Run-Audit {
    param([switch]$WithEgress,[switch]$WithBrowserNetwork,[switch]$Scheduled)
    if($script:auditRunning -or $script:shuttingDown -or $script:presetPrompt){return}
    $script:egressRequested=[bool]($WithEgress -and -not $script:testProcess -and -not $SelfTest)
    $script:browserRequested=[bool]($WithBrowserNetwork -and -not $script:testProcess -and -not $SelfTest)
    $script:scheduledDeep=[bool]($Scheduled -and $script:browserRequested)
    # A deep round also performs the local checks. A busy tick never consumes a pending round.
    $now=$script:scheduleClock.Elapsed.TotalSeconds
    $script:localAt=$now+60
    if($script:scheduledDeep){$script:deepAt=$now+300}
    $script:auditRunning=$true
    $script:watchInvalidated=$false
    $refresh.IsEnabled=$false; $refresh.Content='检查中…'; $floatRefresh.IsEnabled=$false
    try{
        $script:auditMessage='正在重新核对配置…'
        Update-AllViews
        $start=New-ClaudeWorkerStartInfo
        $start.Arguments="-NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$collector`" -Json"
        $start.Arguments+=Get-ChatArgument
        $start.Arguments+=Get-OnlineArguments $script:egressRequested $script:browserRequested $script:egressCountry
        if($ConfigPath){
            $file=(Get-Item -LiteralPath $ConfigPath -Force -ErrorAction Stop)
            if($file -isnot [IO.FileInfo] -or $file.FullName -match '["\x00-\x1f]'){throw 'Invalid config path.'}
            $start.Arguments+=" -ConfigPath `"$($file.FullName)`""
        }
        $start.RedirectStandardOutput=$true; $start.RedirectStandardError=$true
        $start.StandardOutputEncoding=[Text.UTF8Encoding]::new($false,$true)
        $script:auditClock=[Diagnostics.Stopwatch]::StartNew()
        $script:process=[Diagnostics.Process]::Start($start)
        $script:stdout=$script:process.StandardOutput.ReadToEndAsync()
        $script:stderr=$script:process.StandardError.ReadToEndAsync()
    }catch{
        Stop-AuditChild
        Reset-AuditView '无法启动本机检查，旧结果已失效。请检查配置文件和安装位置后重试。'
    }
}

function Receive-Audit {
    if(-not $script:auditRunning -or $script:shuttingDown){return}
    try{
        $timeout=if($script:browserRequested){110}else{90}
        if($script:auditClock.Elapsed.TotalSeconds -ge $timeout){
            Stop-AuditChild
            Reset-AuditView "检查超过 $timeout 秒，旧结果已失效。请重试。"
            return
        }
        if(-not $script:process.HasExited -or -not $script:stdout.IsCompleted -or -not $script:stderr.IsCompleted){return}
        if($script:process.ExitCode -ne 0 -or $script:stdout.IsFaulted -or $script:stderr.IsFaulted -or $script:stderr.Result){
            throw 'Collector failed.'
        }
        $report=$script:stdout.Result | ConvertFrom-Json -ErrorAction Stop
        Stop-AuditChild
        if($script:watchInvalidated){Run-Audit;return}
        $mode=if($script:browserRequested){'browser-network'}elseif($script:egressRequested){'proxy-egress'}else{'offline-local'}
        if($report.schemaVersion -ne 3 -or -not $report.generatedAt -or $report.mode -ne $mode){throw 'Invalid collector output.'}
        if(($null -ne $report.chatOnly -and $report.chatOnly -isnot [bool]) -or
           [bool]$report.chatOnly -ne [bool]$script:lightPreferences.chatOnly){throw 'Mismatched check scope'}
        $age=[DateTimeOffset]::UtcNow - [DateTimeOffset]$report.generatedAt
        if($age.TotalSeconds -ge 120 -or $age.TotalSeconds -lt -5){throw 'Stale report.'}
        $ids=@{}
        foreach($item in $report.checks){
            if(-not $item.id -or $ids.ContainsKey($item.id) -or $item.category -notin $categoryOrder){throw 'Invalid item.'}
            if($item.category -notin $script:visibleCategories -and $item.status -ne 'na'){throw 'Unexpected active item outside check scope.'}
            $ids[$item.id]=$true
        }
        foreach($cat in $categoryOrder){
            if(-not @($report.checks | Where-Object category -eq $cat).Count){throw 'Incomplete collector output.'}
        }
        $listener=$report.checks | Where-Object id -eq 'proxy-listener'
        if(-not $listener){throw 'Missing proxy status.'}
        $script:watchPort=[int]$report.proxyPort
        $script:watchOwner=[int]$report.listenerPid
        $validated=$listener.status -eq 'pass' -and $script:watchOwner -gt 0
        if($validated){$script:wasListening=$true}
        $hadAlert=[bool]$script:watchAlert
        if($validated){$script:watchAlert=''}
        elseif($listener.status -eq 'review' -and $script:watchPort -gt 0){$script:watchAlert='代理监听异常，请检查 DigiLink。'}
        else{$script:watchAlert=''}
        if($hadAlert -ne [bool]$script:watchAlert){Set-LightLayout}
        Merge-EgressResult $report
        Sync-ClaudeSafetyConfirmations $report $script:manualState
        $script:latestReport=$report
        Save-CurrentConfirmations
        Update-AllViews
    }catch{
        if($SelfTest){$script:testFailure=$_.Exception.Message}
        Stop-AuditChild
        Reset-AuditView '本轮检查没有取得完整结果，旧结果已失效。请检查配置和脚本后重试。'
    }
}

function Watch-ClaudeListener {
    if($script:shuttingDown -or $SelfTest){return}
    if($script:testProcess -and $script:testProcess.HasExited){
        $script:testProcess.Dispose()
        $script:testProcess=$null
        if($script:auditRunning){$script:watchInvalidated=$true}else{Run-Audit}
    }
    if($script:watchPort -lt 1 -or $script:watchPort -gt 65535){return}
    # Local socket inventory only. Never open a socket or assume the owner from the port.
    try{
        $listeners=[Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()
        $present=$false
        foreach($address in $listeners){
            if($address.Port -eq $script:watchPort -and $address.Address.Equals([ipaddress]::Loopback)){
                $present=$true;break
            }
        }
        if($present -and $script:watchOwner -gt 0 -and $script:wasListening){
            try{
                $owner=[Diagnostics.Process]::GetProcessById($script:watchOwner)
                try{$present=-not $owner.HasExited}finally{$owner.Dispose()}
            }catch [ArgumentException]{$present=$false}
        }
    }catch{
        if($script:wasListening){
            $script:wasListening=$false
            $script:watchInvalidated=$true
            Reset-AuditView '暂时无法核对代理，旧结果已失效。请重新检查。'
        }
        return
    }
    Set-ListenerPresence $present
}

function Set-ListenerPresence([bool]$present){
    if($null -eq $script:wasListening){$script:wasListening=$present;return}
    if($present -eq $script:wasListening){return}
    $script:wasListening=$present
    if($script:auditRunning){$script:watchInvalidated=$true}
    if(-not $present -and $script:latestReport){
        $script:egressCache.Clear()
        $script:watchOwner=0
        $script:watchAlert='代理监听已消失或进程已退出，请暂缓使用并复查。'
        Set-LightLayout
        foreach($check in $script:latestReport.checks){
            if($check.id -eq 'proxy-listener'){
                $check.status='review'; $check.summary=$script:watchAlert; $check.evidence=@()
            }
            if($check.id -in $script:onlineRows -or $check.id -in $script:disconnectRows){
                $check.confirmationKey=''
                if($check.id -notin $script:onlineRows -and $check.status -in 'risk','review'){continue}
                $check.status='unknown'
                $check.summary='网络状态已改变，等待复查。'; $check.evidence=@()
            }
        }
        Sync-ClaudeSafetyConfirmations $script:latestReport $script:manualState
        Save-CurrentConfirmations
        Update-AllViews
    }
    if(-not $script:auditRunning -and -not $SelfTest){Run-Audit}
}

function Start-DisconnectGuide {
    if($SelfTest -or -not $testButton.IsEnabled -or $script:testProcess){return}
    if(@($script:latestReport.checks | Where-Object {$_.id -eq 'firefox-session' -and $_.status -eq 'pass'}).Count){
        [void][Windows.MessageBox]::Show('先保存工作并退出所有 ClaudeSafe 专用窗口，再点「重新检查」。断线实测会用临时 Firefox，不需要关闭其他浏览器。','ClaudeSafe · 断线实测','OK','Information')
        return
    }
    try{
        $start=New-ClaudeWorkerStartInfo
        $arguments="-NoLogo -NoProfile -STA -ExecutionPolicy RemoteSigned -File `"$script:probePath`" -FromDashboard"
        $arguments+=Get-ChatArgument
        if($ConfigPath){
            $cfg=Get-Item -LiteralPath $ConfigPath -Force
            if($cfg -isnot [IO.FileInfo] -or $cfg.FullName -match '["\x00-\x1f]'){throw 'Invalid configuration path.'}
            $arguments+=" -ConfigPath `"$($cfg.FullName)`""
        }
        $start.Arguments=$arguments
        $script:testProcess=[Diagnostics.Process]::Start($start)
        $testButton.IsEnabled=$false
        Update-AllViews
    }catch{[Windows.MessageBox]::Show('无法打开断线测试。请检查脚本和配置文件。','Claude 安心检查','OK','Error')|Out-Null}
}

function Test-AuditFreshness {
    if(-not $script:latestReport){return}
    $age=[DateTimeOffset]::UtcNow - [DateTimeOffset]$script:latestReport.generatedAt
    if($age.TotalSeconds -ge 180 -or $age.TotalSeconds -lt -5){
        Reset-AuditView '上次检查已超过有效期或系统时间改变，请重新检查。'
        return
    }
    if($script:egressCache.Count){
        $expired=@(foreach($id in $script:egressCache.Keys){
            $age=([DateTimeOffset]::UtcNow-$script:egressCache[$id].stamp).TotalSeconds
            if($age -ge $script:egressCache[$id].lifetime -or $age -lt -5){$id}
        })
        if($expired.Count){Clear-EgressResult '出口检测结果已过期，请重新检查。' $expired}
    }
    if($script:manualState.entries.Count){
        Sync-ClaudeSafetyConfirmations $script:latestReport $script:manualState
        if($script:manualState.dirty){Save-CurrentConfirmations; Update-AllViews}
    }
}

$refresh.Add_Click({Run-Audit})
$chatOnlyBox.Add_Click({Set-ChatScope ($chatOnlyBox.IsChecked -eq $true)})
$autoRefresh.Add_Click({
    $script:lightPreferences.autoRefresh=($autoRefresh.IsChecked -eq $true)
    Save-LightPreferences
    Update-AllViews
    Invoke-ScheduledAudit
})
$floatRefresh.Add_Click({Run-Audit})
$openFull.Add_Click({Show-FullDashboard})
$compact.Add_Click({Switch-LightLayout ($compact.IsChecked -eq $true)})
$expand.Add_Click({Switch-LightLayout $false})
$historyButton.Add_Click({Show-LightHistory})
$guideButton.Add_Click({Show-UsageGuide})
$testButton.Add_Click({Start-DisconnectGuide})
$grip.Add_MouseLeftButtonDown({
    param($sender,$eventArgs)
    if($eventArgs.ClickCount -ge 2){Switch-LightLayout $false;$eventArgs.Handled=$true;return}
    try{$floating.DragMove(); Save-LightPreferences}catch{}
    $eventArgs.Handled=$true
})
$dragArea.Add_MouseLeftButtonDown({
    param($sender,$eventArgs)
    if($eventArgs.ClickCount -ge 2){Show-FullDashboard; $eventArgs.Handled=$true; return}
    if($eventArgs.LeftButton -eq [Windows.Input.MouseButtonState]::Pressed){
        try{$floating.DragMove(); Save-LightPreferences}catch{}
        $eventArgs.Handled=$true
    }
})
$closeFloat.Add_Click({$floating.Close()})
$cards.Add_SizeChanged({
    $hintVisibility=if($cards.ActualHeight -lt 118*$cards.Rows){'Collapsed'}else{'Visible'}
    foreach($card in $cards.Children){if($card.Tag){$card.Tag.Visibility=$hintVisibility}}
})
$window.Add_Closing({param($sender,$eventArgs) if(-not $script:shuttingDown){$eventArgs.Cancel=$true; $sender.Hide()}})

Set-DashboardScope
if($SelfTest){
    $script:detailPanel=New-Object Windows.Controls.StackPanel
    $script:detailCategory='网络链路'
    try{
        $workerCheck=New-ClaudeWorkerStartInfo
        if($workerCheck.UseShellExecute -or -not $workerCheck.CreateNoWindow -or
           $workerCheck.EnvironmentVariables.ContainsKey('PSModulePath') -or
           $workerCheck.FileName -ne (Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe')){
            throw 'Worker module environment not isolated'
        }
        Run-Audit
        while($script:auditRunning){Start-Sleep -Milliseconds 125; Receive-Audit}
        if(-not $script:latestReport){throw "$($script:auditMessage) $($script:testFailure)"}
        $size=$script:detailPanel.Children.Count
        if($cards.Children.Count -ne 7 -or $lampGrid.Children.Count -ne 7 -or $size -lt 1){throw 'Rendering check failed.'}
        $sampleCount=$script:latestReport.checks.Count
        if($script:egressAuto -or $script:egressRequested -or $script:browserAuto -or $script:browserRequested -or
            $script:latestReport.mode -ne 'offline-local' -or $script:testEgressControls.deepAuto.IsChecked -or
            $script:testEgressControls.choice.SelectedValue -cne 'US' -or $script:testEgressControls.auto.IsChecked -or
            -not $script:testEgressControls.once.IsEnabled -or -not $script:testEgressControls.deep.IsEnabled){
            throw 'Unexpected network defaults or missing controls'
        }
        if($script:detailPanel.Children[0].Tag -ne 'public-egress'){throw 'Network controls not first'}
        if($script:detailPanel.Children[1].Tag -ne 'disconnect-close' -or -not $script:testWatchBox.IsEnabled -or
           $script:testWatchBox.IsChecked -or $script:testWatchBox.Tag.Text -notmatch 'Cloudflare'){throw 'Missing watch consent'}
        foreach($setting in $true,$false){
            $script:testWatchBox.IsChecked=$setting
            $script:testWatchBox.RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.Primitives.ButtonBase]::ClickEvent))
            if(($script:testWatchBox.Tag.Text -match '已保存') -ne $setting){throw 'Watch control failed'}
        }
        'PASS dedicated window watch controls, isolated from scheduled checks'
        $help=New-UsageGuide
        $toolbar.Measure([Windows.Size]::new([double]::PositiveInfinity,[double]::PositiveInfinity))
        if($help.Children.Count -ne 10 -or ($script:guideSteps.Values -join '') -notmatch 'about:support' -or
            ($script:guideSteps.Values -join '') -notmatch 'IP 检测页.*确认后.*claude\.ai' -or
            $guideButton.Template -ne $script:dashboardButtonTemplate -or $toolbar.DesiredSize.Width -gt 700){
            throw 'Guide or minimum toolbar width check failed'
        }
        $linkPanel=New-Object Windows.Controls.StackPanel
        Add-ExternalLinkControls $linkPanel
        if($linkPanel.Children[0].IsEnabled -or $linkPanel.Children[0].Content -ne '打开本机测试链接'){
            throw 'External link should be present but disabled during self-test'
        }
        $examples=@(
            [pscustomobject]@{id='external-link-test';status='unknown'}
            [pscustomobject]@{id='proxy-layers';status='review'}
            [pscustomobject]@{id='proxy-listener';status='review'}
            [pscustomobject]@{id='firefox-egress';status='unknown';source='collector'}
        )
        if((Get-FirstConcern $examples).id -ne 'proxy-listener' -or
           (Get-UnverifiedReason $examples[3]) -notmatch '深度检测' -or (Get-ActionHint $examples[0]) -notmatch '本机测试链接'){
            throw 'Missing priority or unverified explanation'
        }
        'PASS local usage guide, toolbar, actionable priority and inactive link test'
        $initialReport=$script:latestReport
        $initialAlert=$script:watchAlert; $script:watchAlert=''
        $script:egressCache['dummy']=@{}
        $script:auditRunning=$true
        Set-ChatScope $true
        $script:auditRunning=$false
        if($script:lightPreferences.chatOnly -or -not $script:latestReport){throw 'Changed scope during audit'}
        Set-ChatScope $true
        if($script:latestReport -or $script:egressCache.Count -or (Get-ChatArgument) -ne ' -ChatOnly'){throw 'Scope transition retained results'}
        $testRows=@(foreach($cat in $categoryOrder){
            [pscustomobject]@{
                id='fixture';category=$cat;title='fixture';status=if($cat -in $script:chatSkipped){'na'}else{'pass'}
                automated=$true;summary='fixture';remediation='';evidence=@()
            }
        })
        $script:latestReport=[pscustomobject]@{chatOnly=$true;checks=$testRows;generatedAt=(Get-Date).ToString('o')}
        # Exercise both checkbox directions in memory, never using real confirmations.
        $script:latestReport|Add-Member -NotePropertyName profileId -NotePropertyValue ('1'*64)
        $locationBackup=$testRows[4]
        $testRows[4]=[pscustomobject]@{id='windows-location';category='定位权限';title='Windows 定位权限';automated=$false
            summary='请核对';remediation='检查定位服务';status='unknown';blocking=$false;confirmationKey='2'*64;evidence=@()}
        $script:detailCategory='定位权限'
        Sync-ClaudeSafetyConfirmations $script:latestReport $script:manualState
        Update-AllViews
        foreach($checked in $true,$false){
            $box=$script:detailPanel.Children[0].Child.Children | Where-Object {$_ -is [Windows.Controls.CheckBox]}
            if(-not $box -or -not $box.IsEnabled -or $box.IsChecked -eq $checked -or $box.Content.Text -notmatch '总开关为关'){
                throw 'Missing or incorrect location checkbox'
            }
            $box.IsChecked=$checked
            $box.RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.Primitives.ButtonBase]::ClickEvent))
            if($script:latestReport.counts.confirmed -ne [int]$checked -or
               ($testRows[4].status -eq 'pass') -ne $checked -or
               ($script:detailPanel.Children[0].Child.Children[0].Text -match '^人工确认') -ne $checked){
                throw 'Location confirmation did not update the details'
            }
        }
        'PASS manual location confirmation and revocation in chat mode'
        $script:detailCategory='网络链路'
        $testRows[4]=$locationBackup
        Update-ClaudeSafetyReport $script:latestReport
        Update-AllViews
        $titleRow.Measure([Windows.Size]::new(690,[double]::PositiveInfinity))
        $titleRow.Arrange([Windows.Rect]::new(0,0,690,$titleRow.DesiredSize.Height))
        if($cards.Children.Count -ne 4 -or $cards.Rows -ne 2 -or $chatOnlyBox.ActualWidth -lt 75 -or $subtitle.ActualWidth -lt 290 -or
           $lampGrid.Columns -ne 4 -or $lampGrid.Children.Count -ne 4 -or $overallDot.Visibility -ne 'Collapsed' -or
           ($lampGrid.Children.Tag -join ',') -ne '设备环境,浏览器隔离,网络链路,定位权限' -or
           $floatState.Text -ne '4 个绿灯' -or (Get-FirstConcern $testRows) -or
           $overallDot.Fill.Color -ne (Get-Brush $lampColors.pass).Color -or
           $script:lightPreferences.history[0].lamps -cne 'GGGG' -or (Get-LightHistoryText) -match '账号|Code|第三方'){
            throw 'Chat mode scope or narrow title bar check failed'
        }
        $testRows[3].status='unknown'
        Update-ClaudeSafetyReport $script:latestReport
        Update-AllViews
        if($floatState.Text -ne '3 绿 · 1 灰' -or $script:lightPreferences.history[0].lamps -cne 'GGUG' -or
            (Get-LightHistoryText) -notmatch '网络灰'){throw 'Incorrect chat counts or history'}
        $shell.Measure([Windows.Size]::new($floating.Width,[double]::PositiveInfinity))
        $shell.Arrange([Windows.Rect]::new(0,0,$floating.Width,$shell.DesiredSize.Height))
        if($floating.Width -ne 310 -or $dragArea.ActualWidth -lt $floatState.Margin.Left+$floatState.ActualWidth+$floatTitle.ActualWidth -or
            $lampGrid.Children[0].ActualWidth -lt 50 -or $script:lights['浏览器隔离'].Label.ActualWidth -lt 25){
            throw 'Chat header or lamp labels clipped'
        }
        Switch-LightLayout $true
        if($floating.Width -ne 152 -or $floatHeader.Visibility -ne 'Collapsed' -or $lampGrid.Children.Count -ne 4 -or
           $script:lights['网络链路'].Label.Visibility -ne 'Collapsed'){throw 'Compact chat mode failed'}
        $script:watchAlert='测试'
        $testRows[3].status='review'
        Set-LightLayout
        Update-ClaudeSafetyReport $script:latestReport
        Update-AllViews
        if($floating.Width -ne 310 -or $floatHeader.Visibility -ne 'Visible' -or $floatState.Text -ne '代理异常' -or
           $script:lightPreferences.history[0].lamps -cne 'GGRG' -or $lampGrid.Children.Count -ne 4){throw 'Chat alert failed'}
        $script:watchAlert=''
        Switch-LightLayout $false
        $testRows[0].id='external-link-test'
        $skipPanel=New-Object Windows.Controls.StackPanel
        Add-DetailCard $skipPanel $testRows[0]
        if(@($skipPanel.Children[0].Child.Children|Where-Object {$_ -is [Windows.Controls.Button]}).Count){throw 'Skipped external test button visible'}
        $script:latestReport=$null
        Update-AllViews
        if($script:lightPreferences.history[0].lamps -cne 'UUUU' -or $lampGrid.Children.Count -ne 4){throw 'Stale chat result retained'}
        Set-ChatScope $false
        if($chatOnlyBox.IsChecked -or (Get-ChatArgument) -or $script:latestReport -or $lampGrid.Children.Count -ne 7 -or
           $lampGrid.Columns -ne 7 -or $floating.Width -ne 445 -or $overallDot.Visibility -ne 'Visible' -or
           $cards.Rows -ne 4 -or (Get-LightHistoryText) -notmatch '账号[红绿灰]'){throw 'Failed to return to full mode'}
        $script:latestReport=$initialReport; $script:watchAlert=$initialAlert
        Update-AllViews
        if($cards.Children.Count -ne 7){throw 'Missing full mode cards'}
        'PASS four chat lights and cards, narrow title, compact mode, proxy alert, history, stale data and full mode restoration'
        # Measure at less than the minimum detail window width, including the scroll bar.
        $script:detailPanel.Measure([Windows.Size]::new(530,[double]::PositiveInfinity))
        $script:detailPanel.Arrange([Windows.Rect]::new(0,0,530,$script:detailPanel.DesiredSize.Height))
        foreach($control in $script:testEgressControls.Values){
            if($control.ActualHeight -lt 12 -or $control.ActualWidth -lt $control.DesiredSize.Width-$control.Margin.Left-$control.Margin.Right-1){
                throw 'Narrow network view clipped a probe control'
            }
        }
        $script:detailCategory='设备环境'
        Update-DetailPanel
        if($script:detailPanel.Children[0].Tag -ne 'timezone' -or $script:testDeviceControls.remove.IsEnabled -or
           $script:testDeviceControls.save.IsEnabled -ne (-not $ConfigPath)){throw 'Device preset controls unavailable or unsafe'}
        $remove=$script:testDeviceControls.remove
        $script:detailPanel.Measure([Windows.Size]::new(530,[double]::PositiveInfinity))
        $script:detailPanel.Arrange([Windows.Rect]::new(0,0,530,$script:detailPanel.DesiredSize.Height))
        $surface=$remove.Template.FindName('Surface',$remove)
        $caption=$remove.Template.FindName('Caption',$remove)
        if($surface.Background.Color.ToString() -ne '#FF303947' -or
            $caption.GetValue([Windows.Documents.TextElement]::ForegroundProperty).Color.ToString() -ne '#FFC4CDDB' -or
            $caption.Content -ne '清除本机预设' -or $caption.ActualHeight -lt 12 -or $caption.ActualWidth -lt 65){
            throw 'Disabled preset caption missing, clipped or low contrast'
        }
        'PASS disabled preset button foreground, background and caption size'
        $script:auditRunning=$true
        Update-DetailPanel
        if($script:testDeviceControls.save.IsEnabled -or $script:testDeviceControls.remove.IsEnabled){throw 'Preset editable while busy'}
        $script:auditRunning=$false
        $script:detailCategory='网络链路'
        Update-DetailPanel
        'PASS device preset controls, busy lock and narrow network layout'
        # Synthetic tests of the argument builder and snapshot logic only.
        # Run-Audit refuses both online switches for every -SelfTest process.
        if((Get-OnlineArguments $false $false 'US') -ne '' -or
            (Get-OnlineArguments $true $false 'US') -ne ' -CheckEgress -ExpectedCountry US' -or
            (Get-OnlineArguments $false $true '') -ne ' -CheckBrowserNetwork' -or
            (Get-OnlineArguments $true $true 'US') -ne ' -CheckEgress -CheckBrowserNetwork -ExpectedCountry US'){
            throw 'Unexpected online arguments'
        }
        function New-OnlineSample([string]$mode){
            $rows=@(foreach($id in $script:onlineRows){
                $deep=$id -in $script:browserRows
                $fresh=($mode -eq 'browser-network' -or ($mode -eq 'proxy-egress' -and -not $deep))
                [pscustomobject]@{
                    id=$id;category='网络链路';confirmationKey='a'*64;automated=$true
                    status=if($fresh){'pass'}else{'unknown'}
                    source=if(-not $fresh){'collector'}elseif($deep){'browser-probe'}else{'egress'}
                    summary='';remediation='';evidence=@()
                }
            })
            [pscustomobject]@{mode=$mode;checks=$rows;generatedAt=[DateTimeOffset]::UtcNow;profileId='c'*64;listenerPid=11;proxyPort=7892}
        }
        $script:testEgressControls.deepAuto.IsChecked=$true
        $script:testEgressControls.deepAuto.RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.Primitives.ButtonBase]::ClickEvent))
        if(-not $script:browserAuto -or -not $script:lightPreferences.deepEvery5Minutes -or
            $script:testEgressControls.auto.IsEnabled -or $script:auditRunning){throw 'Deep schedule toggle failed'}
        $script:scheduledDeep=$true
        Merge-EgressResult (New-OnlineSample 'browser-network')
        foreach($snapshot in $script:egressCache.Values){$snapshot.stamp=[DateTimeOffset]::UtcNow.AddSeconds(-310)}
        $carry=New-OnlineSample 'offline-local'
        Merge-EgressResult $carry
        Test-AuditFreshness
        if($script:egressCache.Count -ne 8 -or @($carry.checks|Where-Object status -eq 'pass').Count -ne 8){throw 'Scheduled results expired between rounds'}
        foreach($snapshot in $script:egressCache.Values){$snapshot.stamp=[DateTimeOffset]::UtcNow.AddSeconds(-361)}
        Test-AuditFreshness
        if($script:egressCache.Count){throw 'Scheduled results did not expire'}
        $script:scheduledDeep=$false
        $script:testEgressControls.deepAuto.IsChecked=$false
        $script:testEgressControls.deepAuto.RaiseEvent([Windows.RoutedEventArgs]::new([Windows.Controls.Primitives.ButtonBase]::ClickEvent))
        if($script:browserAuto -or $script:lightPreferences.deepEvery5Minutes -or -not $script:testEgressControls.auto.IsEnabled){
            throw 'Disabling deep schedule failed'
        }
        'PASS deep opt-in, opt-out, 5 minute interval and bounded 6 minute evidence'
        Merge-EgressResult (New-OnlineSample 'browser-network')
        $copy=New-OnlineSample 'offline-local'
        foreach($id in 'proxy-layers','proxy-bypass','ipv6-local','firefox-language','external-handler'){
            $copy.checks+=[pscustomobject]@{id=$id;category=if($id -in 'external-handler','firefox-language'){'浏览器隔离'}else{'网络链路'};status='review'}
        }
        Merge-EgressResult $copy
        if($script:egressCache.Count -ne 8 -or @($copy.checks|Where-Object status -eq 'pass').Count -ne 8 -or
            @($copy.checks|Where-Object source -eq 'browser-probe').Count -ne 5){throw 'Lost valid snapshot'}
        $prior=[DateTimeOffset]::UtcNow.AddSeconds(-60)
        $script:egressCache['dns-egress'].stamp=$prior
        Merge-EgressResult (New-OnlineSample 'proxy-egress')
        if($script:egressCache['dns-egress'].stamp -ne $prior){throw 'Single query renewed unrelated result'}
        $script:egressCache['dns-egress'].stamp=[DateTimeOffset]::UtcNow.AddSeconds(-181)
        Test-AuditFreshness
        if($script:egressCache.Count -ne 7 -or $script:egressCache.ContainsKey('dns-egress') -or
           $script:expiredRows['dns-egress'] -notmatch '已过期'){throw 'Individual expiry failed'}
        $copy=New-OnlineSample 'offline-local'
        foreach($item in $copy.checks){$item.confirmationKey='b'*64}
        Merge-EgressResult $copy
        if($script:egressCache.Count -or @($copy.checks|Where-Object status -eq 'pass').Count){throw 'Mismatched egress binding'}
        Merge-EgressResult (New-OnlineSample 'browser-network')
        $copy=New-OnlineSample 'proxy-egress'
        $copy.checks[0].status='unknown'
        Merge-EgressResult $copy
        if($script:egressCache.ContainsKey('dns-egress')){throw 'Browser evidence survived failed proxy reading'}
        Merge-EgressResult (New-OnlineSample 'browser-network')
        $copy=New-OnlineSample 'proxy-egress'
        ($copy.checks | Where-Object id -eq 'ip-change').status='review'
        Merge-EgressResult $copy
        if($script:egressCache.ContainsKey('firefox-egress')){throw 'Browser evidence survived network alert'}
        foreach($snapshot in $script:egressCache.Values){$snapshot.stamp=[DateTimeOffset]::UtcNow.AddSeconds(-181)}
        Test-AuditFreshness
        if($script:egressCache.Count -or ($script:latestReport.checks | Where-Object id -eq 'public-egress').status -ne 'unknown'){
            throw 'Expired egress evidence retained'
        }
        Merge-EgressResult (New-OnlineSample 'browser-network')
        $script:testEgressControls.choice.SelectedIndex=1
        if($script:egressCountry -ne '' -or $script:egressCache.Count){throw 'Display only selection failed'}
        $script:testEgressControls.choice.SelectedIndex=0
        if($script:egressCountry -ne 'US'){throw 'Country selection failed'}
        'PASS offline egress controls, default region, display only, independent consent, eight bounded snapshots and alerts'
        $script:watchAlert=''
        Switch-LightLayout $true
        if($floating.Width -ne 218 -or $floatHeader.Visibility -ne 'Collapsed' -or
            (Get-LightHistoryText) -notmatch '网络[红绿灰]'){throw 'Compact layout or history check failed.'}
        $script:wasListening=$true
        Merge-EgressResult (New-OnlineSample 'browser-network')
        Set-ListenerPresence $false
        Set-ListenerPresence $true
        if(@($script:latestReport.checks | Where-Object {$_.id -eq 'upstream-loss-test' -and ($_.confirmationKey -or $_.status -eq 'pass')}).Count){
            throw 'Upstream loss confirmation survived a listener change'
        }
        if($script:egressCache.Count -or $floating.Width -ne 445 -or $script:latestReport.readiness -ne 'hold' -or
            $script:lightPreferences.history[0].lamps[3] -ne 'R'){throw 'Proxy alert or recovery check failed.'}
        Reset-AuditView 'Simulated failed refresh'
        if($cards.Children.Count -or $script:latestReport -or $script:detailPanel.Children.Count -ne 1 -or
            @($script:lights.Values | Where-Object {$_.Dot.Fill.Color -ne $overallDot.Fill.Color}).Count){
            throw 'Failed refresh retained stale results.'
        }
        "PASS hidden WPF rendering, $sampleCount checks, seven lights, compact layout, history, alerts, stale data cleared"
    }finally{Stop-AuditChild}
    return
}

$poll=New-Object Windows.Threading.DispatcherTimer
$poll.Interval=[TimeSpan]::FromMilliseconds(250)
$poll.Add_Tick({Receive-Audit})
$watch=New-Object Windows.Threading.DispatcherTimer
$watch.Interval=[TimeSpan]::FromSeconds(2)
$watch.Add_Tick({Watch-ClaudeListener; Invoke-ScheduledAudit})
$freshness=New-Object Windows.Threading.DispatcherTimer
$freshness.Interval=[TimeSpan]::FromSeconds(5)
$freshness.Add_Tick({Test-AuditFreshness})
$floating.Add_ContentRendered({
    Set-LightLayout
    if($autoRefresh.IsChecked){Invoke-ScheduledAudit}else{Run-Audit}
    if($Full){Show-FullDashboard}
})
try{
    $poll.Start(); $freshness.Start(); $watch.Start()
    $floating.ShowDialog()|Out-Null
}finally{
    $script:shuttingDown=$true
    $poll.Stop(); $freshness.Stop(); $watch.Stop()
    if($script:testProcess){$script:testProcess.Dispose()}
    Stop-AuditChild
    if($window.IsVisible){$window.Close()}
    try{$script:singleInstanceMutex.ReleaseMutex()}catch{}
    $script:singleInstanceMutex.Dispose()
}
