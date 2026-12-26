[CmdletBinding()]
param(
    [string]$ConfigPath,
    [switch]$Full,
    [switch]$SelfTest
)

$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'ClaudeSafetyState.ps1')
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
$script:egressCountry='US'
$script:egressSnapshot=$null
$script:egressRequested=$false
$script:regionOptions=$null
$script:probePath=Join-Path $PSScriptRoot 'Test-ClaudeSafeDisconnect.ps1'
$script:auditMessage='正在检查，请稍候…'
$script:manualStatePath=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'ClaudeSafety\Confirmations\current.json'
$script:manualState=New-ClaudeConfirmationState
$script:lightPath=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'ClaudeSafety\Light\preferences.json'
$script:lightPreferences=@{compact=$false;history=@();left=$null;top=$null}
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

function Get-Brush([string]$value){
    return [Windows.Media.BrushConverter]::new().ConvertFrom($value)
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
$window.MinWidth=750; $window.MinHeight=588
$window.Width=[math]::Min(980.0,[Windows.SystemParameters]::WorkArea.Width)
$window.Height=[math]::Min(758.0,[Windows.SystemParameters]::WorkArea.Height)
$window.Background=Get-Brush '#11151C'
$window.WindowStartupLocation='CenterScreen'

$root=New-Object Windows.Controls.DockPanel; $root.Margin='16,12,8,6'; $window.Content=$root
$header=New-Object Windows.Controls.StackPanel; [Windows.Controls.DockPanel]::SetDock($header,'Top'); $root.Children.Add($header)|Out-Null
$titleRow=New-Object Windows.Controls.StackPanel; $titleRow.Orientation='Horizontal'; $titleRow.Margin='0,0,0,8'; $header.Children.Add($titleRow)|Out-Null
$title=New-Object Windows.Controls.TextBlock; $title.Text='Claude 安心检查'; $title.FontSize=24; $title.FontWeight='SemiBold'; $title.Foreground='White'; $titleRow.Children.Add($title)|Out-Null
$subtitle=New-Object Windows.Controls.TextBlock; $subtitle.Text='绿灯有证据，红灯需处理，灰灯未知或不适用'; $subtitle.Margin='16,0,0,0'; $subtitle.VerticalAlignment='Center'; $subtitle.Foreground=Get-Brush '#AEB7C4'; $titleRow.Children.Add($subtitle)|Out-Null
$toolbar=New-Object Windows.Controls.StackPanel; $toolbar.Orientation='Horizontal'; $header.Children.Add($toolbar)|Out-Null
$refresh=New-Object Windows.Controls.Button; $refresh.Content='重新检查'; $refresh.Padding='18,7'; $refresh.Margin='0,0,12,10'; $refresh.Background=Get-Brush '#6C63FF'; $refresh.Foreground='White'; $refresh.BorderThickness=0; $toolbar.Children.Add($refresh)|Out-Null
$autoRefresh=New-Object Windows.Controls.CheckBox; $autoRefresh.Content='每 60 秒自动复查'; $autoRefresh.IsChecked=$true; $autoRefresh.VerticalAlignment='Center'; $autoRefresh.Margin='0,0,18,10'; $autoRefresh.Foreground=Get-Brush '#D7DCE3'; $toolbar.Children.Add($autoRefresh)|Out-Null
$compact=New-Object Windows.Controls.CheckBox; $compact.Content='紧凑悬浮窗'; $compact.IsChecked=$script:lightPreferences.compact; $compact.VerticalAlignment='Center'; $compact.Margin='0,0,18,10'; $compact.Foreground=Get-Brush '#D7DCE3'; $toolbar.Children.Add($compact)|Out-Null
function New-ToolbarButton([string]$caption){
    $b=New-Object Windows.Controls.Button; $b.Content=$caption; $b.Padding='12,6'; $b.Margin='0,0,8,10'
    $b.Background=Get-Brush '#2A3442'; $b.Foreground='White'; $b.BorderThickness=0
    $toolbar.Children.Add($b)|Out-Null
    return $b
}
$historyButton=New-ToolbarButton '灯色记录'
$testButton=New-ToolbarButton '断线实测…'
$testButton.ToolTip='先查看范围及提示，准备好后才会启动测试。'
$testButton.IsEnabled=$false
$summary=New-Object Windows.Controls.TextBlock; $summary.FontSize=14; $summary.Margin='0,0,0,9'; $summary.Foreground='White'; $summary.TextWrapping='Wrap'; $header.Children.Add($summary)|Out-Null
$cards=New-Object Windows.Controls.Primitives.UniformGrid; $cards.Columns=2; $cards.Rows=4; $root.Children.Add($cards)|Out-Null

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
    $once=New-Object Windows.Controls.Button; $once.Content='检查一次'; $once.Padding='14,4'; $once.Margin='0,0,14,4'
    $once.Height=30; $once.Background=Get-Brush '#6256DC'; $once.Foreground='White'; $once.BorderThickness=0
    $auto=New-Object Windows.Controls.CheckBox; $auto.Content='本次运行自动检查'; $auto.Foreground='White'
    $auto.Margin='0,7,0,4'; $auto.IsChecked=$script:egressAuto
    $once.IsEnabled=$choice.IsEnabled=(-not $script:auditRunning -and -not $script:testProcess)
    if($script:auditRunning -and $script:egressRequested){$once.Content='检查中…'}
    if($SelfTest){$script:testEgressControls=@{once=$once;auto=$auto;choice=$choice}}
    $choice.Add_SelectionChanged({
        param($sender,$eventArgs)
        if($sender.SelectedIndex -lt 0 -or $script:auditRunning){return}
        $script:egressCountry=[string]$sender.SelectedValue
        Clear-EgressResult '预期地区已改变，请重新检查。'
    })
    $once.Add_Click({Run-Audit -WithEgress})
    $auto.Add_Click({
        param($sender,$eventArgs)
        $script:egressAuto=($sender.IsChecked -eq $true)
        Update-AllViews
    })
    foreach($control in $caption,$choice,$once,$auto){$line.Children.Add($control)|Out-Null}
    $body.Children.Add($line)|Out-Null
    $info=New-Object Windows.Controls.TextBlock; $info.TextWrapping='Wrap'; $info.FontSize=12
    $info.Foreground=Get-Brush '#B6C5DA'; $info.Margin='0,0,0,3'
    $frequency=if(-not $script:egressAuto){'自动联网已关。'}elseif($autoRefresh.IsChecked){'本次运行每 60 秒查询。'}else{'定时复查已暂停，请在主界面开启每 60 秒自动复查。'}
    $info.Text="$frequency 经 DigiLink 查询 Cloudflare，对方可见出口 IP。本机不保存完整 IP。结果最多保留 3 分钟。"
    $body.Children.Add($info)|Out-Null
}

function Clear-EgressResult([string]$reason){
    $script:egressSnapshot=$null
    if(-not $script:latestReport){return}
    $item=$script:latestReport.checks | Where-Object id -eq 'public-egress'
    if(-not $item){return}
    $item.automated=$true; $item.source='egress'; $item.status='unknown'
    $item.summary=$reason; $item.evidence=@()
    $item.remediation='检查前核对预期地区。若切换了节点或模式，请重新查询。'
    Sync-ClaudeSafetyConfirmations $script:latestReport $script:manualState
    Save-CurrentConfirmations
    Update-AllViews
}

# Reuse a single result in memory across local refreshes. A refresh never
# renews its timestamp. Failed checks also replace previous passes.
function Merge-EgressResult($report){
    $item=@($report.checks|Where-Object id -eq 'public-egress')
    if($item.Count -ne 1){throw 'Missing egress item'}
    $item=$item[0]
    if($report.mode -eq 'proxy-egress'){
        if($item.automated -ne $true -or $item.source -ne 'egress'){throw 'Missing probe result'}
        $script:egressSnapshot=@{stamp=[DateTimeOffset]$report.generatedAt;country=$script:egressCountry;item=$item}
        return
    }
    $past=$script:egressSnapshot
    if(-not $past){return}
    $seconds=([DateTimeOffset]::UtcNow-$past.stamp).TotalSeconds
    if($seconds -lt -5 -or $seconds -ge 180 -or $past.country -ne $script:egressCountry -or
        $item.confirmationKey -cnotmatch '^[a-f0-9]{64}$' -or $item.confirmationKey -cne $past.item.confirmationKey -or
        @($report.checks|Where-Object {$_.category -eq '网络链路' -and $_.status -in 'risk','review'}).Count){
        $script:egressSnapshot=$null
        return
    }
    foreach($field in 'status','automated','source','summary','evidence','remediation'){$item.$field=$past.item.$field}
}

function Add-DetailCard($panel,$check){
    $border=New-Object Windows.Controls.Border; $border.Background=Get-Brush '#1B222D'; $border.CornerRadius=8; $border.Padding=12; $border.Margin='0,0,0,9'
    $body=New-Object Windows.Controls.StackPanel; $border.Child=$body
    $label=if(-not $check.automated -and $check.status -eq 'pass'){'人工确认'}elseif($check.source -eq 'probe' -and $check.status -eq 'pass'){'断线实测'}elseif($check.blocking -and $check.status -eq 'unknown'){'关键项未验证'}else{$labels[$check.status]}
    if($check.source -eq 'egress' -and $check.status -eq 'pass'){$label='地区匹配'}
    $heading=New-Object Windows.Controls.TextBlock; $heading.Text="$label · $($check.title)"; $heading.FontSize=16; $heading.FontWeight='SemiBold'; $heading.Foreground=Get-Brush $colors[$check.status]; $heading.TextWrapping='Wrap'; $body.Children.Add($heading)|Out-Null
    $desc=New-Object Windows.Controls.TextBlock; $desc.Text=$check.summary; $desc.TextWrapping='Wrap'; $desc.Margin='0,4,0,3'; $desc.Foreground=Get-Brush '#D7DCE3'; $body.Children.Add($desc)|Out-Null
    $evidence=@($check.evidence)
    if($evidence.Count){
        $shown=@($evidence | Select-Object -First 4)
        if($evidence.Count -gt 4){$shown += "……另有 $($evidence.Count-4) 条技术记录"}
        $ev=New-Object Windows.Controls.TextBlock; $ev.Text=($shown -join "`n"); $ev.TextWrapping='Wrap'; $ev.FontFamily='Consolas'; $ev.FontSize=11; $ev.Foreground=Get-Brush '#8FA0B5'; $body.Children.Add($ev)|Out-Null
    }
    $tip=New-Object Windows.Controls.TextBlock; $tip.Text="建议：$($check.remediation)"; $tip.TextWrapping='Wrap'; $tip.Margin='0,6,0,0'; $tip.Foreground=Get-Brush '#AEB7C4'; $body.Children.Add($tip)|Out-Null
    if($check.id -eq 'public-egress'){Add-EgressControls $body}
    if(-not $check.automated){
        $confirm=New-Object Windows.Controls.CheckBox; $confirm.IsChecked=($check.status -eq 'pass'); $confirm.Margin='0,10,0,0'; $confirm.Foreground=Get-Brush '#D7DCE3'
        $confirmText=New-Object Windows.Controls.TextBlock; $confirmText.Text="我已人工核对并确认：$($check.remediation)"; $confirmText.TextWrapping='Wrap'; $confirm.Content=$confirmText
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
    foreach($item in @($items | Sort-Object @{Expression={if($_.id -eq 'public-egress'){1.5}else{switch($_.status){'risk'{0};'review'{1};'unknown'{2};'pass'{3};'info'{4};default{5}}}}})){Add-DetailCard $script:detailPanel $item}
}

function Show-CategoryDetails([string]$category){
    $detail=New-Object Windows.Window
    $detail.Title="$($categoryNames[$category]) · 详细项目"
    $detail.Width=760; $detail.Height=650; $detail.MinWidth=620; $detail.MinHeight=460
    $detail.Background=Get-Brush '#11151C'; $detail.WindowStartupLocation='CenterOwner'; $detail.Owner=$window
    $detailRoot=New-Object Windows.Controls.DockPanel; $detailRoot.Margin='18'; $detail.Content=$detailRoot
    $detailTitle=New-Object Windows.Controls.TextBlock; $detailTitle.Text="$($categoryNames[$category]) · 详细项目"; $detailTitle.FontSize=24; $detailTitle.FontWeight='SemiBold'; $detailTitle.Foreground='White'; $detailTitle.Margin='0,0,0,12'; [Windows.Controls.DockPanel]::SetDock($detailTitle,'Top'); $detailRoot.Children.Add($detailTitle)|Out-Null
    $detailScroll=New-Object Windows.Controls.ScrollViewer; $detailScroll.VerticalScrollBarVisibility='Auto'; $detailRoot.Children.Add($detailScroll)|Out-Null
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
    $session=$items | Where-Object id -eq 'firefox-session'
    if($session -and -not $action){$resultText=$session.summary}

    $border=New-Object Windows.Controls.Border; $border.Background=Get-Brush '#1B222D'; $border.CornerRadius=9; $border.Padding='12,8'; $border.Margin='0,0,8,8'
    $body=New-Object Windows.Controls.StackPanel; $border.Child=$body
    $top=New-Object Windows.Controls.DockPanel; $body.Children.Add($top)|Out-Null
    $badge=New-Object Windows.Controls.Border; $badge.Background=Get-Brush $badgeColor; $badge.CornerRadius=10; $badge.Padding='8,3'; $badge.HorizontalAlignment='Right'; [Windows.Controls.DockPanel]::SetDock($badge,'Right'); $top.Children.Add($badge)|Out-Null
    $badgeText=New-Object Windows.Controls.TextBlock; $badgeText.Text=$badgeLabel; $badgeText.Foreground='White'; $badgeText.FontWeight='Bold'; $badge.Child=$badgeText
    $heading=New-Object Windows.Controls.TextBlock; $heading.Text=$categoryNames[$category]; $heading.FontSize=19; $heading.FontWeight='SemiBold'; $heading.Foreground='White'; $top.Children.Add($heading)|Out-Null
    $heading.ToolTip=$categoryHints[$category]
    $hint=New-Object Windows.Controls.TextBlock; $hint.Text=$categoryHints[$category]; $hint.TextTrimming='CharacterEllipsis'; $hint.Margin='0,3,0,2'; $hint.Foreground=Get-Brush '#AEB7C4'; $body.Children.Add($hint)|Out-Null
    if($window.Height -lt 665){$hint.Visibility='Collapsed'}
    $result=New-Object Windows.Controls.TextBlock; $result.Text=$resultText; $result.TextTrimming='CharacterEllipsis'; $result.Margin='0,3'; $result.ToolTip=$resultText; $result.Foreground=Get-Brush $(if($action){$badgeColor}else{'#D7DCE3'}); $body.Children.Add($result)|Out-Null
    $bottom=New-Object Windows.Controls.DockPanel; $body.Children.Add($bottom)|Out-Null
    $button=New-Object Windows.Controls.Button; $button.Content='查看详情'; $button.Tag=$category; $button.Margin='6,0,0,0'; $button.Padding='10,3'; $button.Background=Get-Brush '#2A3442'; $button.Foreground='White'; $button.BorderThickness=0
    $button.Add_Click({param($sender,$eventArgs) Show-CategoryDetails ([string]$sender.Tag)})
    [Windows.Controls.DockPanel]::SetDock($button,'Right'); $bottom.Children.Add($button)|Out-Null
    $counts=New-Object Windows.Controls.TextBlock; $counts.Text="自动 $pass · 人工 $confirmed · 待核 $manual · 未知 $indeterminate · 说明 $info · 不适用 $na"; $counts.FontSize=11; $counts.TextTrimming='CharacterEllipsis'; $counts.ToolTip=$counts.Text; $counts.VerticalAlignment='Center'; $counts.Foreground=Get-Brush '#AEB7C4'; $bottom.Children.Add($counts)|Out-Null
    $border.Tag=$hint
    $cards.Children.Add($border)|Out-Null
}

function Update-FullDashboard {
    $cards.Children.Clear()
    if(-not $script:latestReport){
        $summary.Text=$script:auditMessage
        $summary.Foreground=Get-Brush '#AEB7C4'
        return
    }
    $report=$script:latestReport
    $stamp=([datetime]$report.generatedAt).ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss')
    $red=$report.counts.review+$report.counts.risk
    $readinessText=if($script:watchAlert){$script:watchAlert}elseif($script:auditRunning){'复查中，当前显示上次结果。'}elseif($red){'请先处理红灯项目，暂不要打开 Claude。'}elseif($report.readiness -eq 'hold'){'关键项目尚未验证，暂不要打开 Claude。'}elseif($report.readiness -eq 'incomplete'){'尚有项目未验证，请查看灰灯详情。'}else{'已核对适用项目，详情可查证据来源。'}
    $summary.Text="$readinessText $($script:stateMessage)`n自动通过 $($report.counts.pass) · 人工确认 $($report.counts.confirmed) · 待核对 $($report.counts.manual) · 无法确定 $($report.counts.indeterminate) · 需处理 $red   |   $stamp"
    $hasGray=$false
    foreach($category in $categoryOrder){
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
$floating.Width=445; $floating.SizeToContent='Height'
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
$floatRefresh=New-Object Windows.Controls.Button; $floatRefresh.Content='↻'; $floatRefresh.ToolTip='立即重新检查'; $floatRefresh.Width=24; $floatRefresh.Height=22; $floatRefresh.Margin='3,0,0,0'; $floatRefresh.Background=Get-Brush '#2A3442'; $floatRefresh.Foreground='White'; $floatRefresh.BorderThickness=0; $floatActions.Children.Add($floatRefresh)|Out-Null
$openFull=New-Object Windows.Controls.Button; $openFull.Content='详情'; $openFull.ToolTip='打开完整检查界面'; $openFull.Padding='8,2'; $openFull.Margin='3,0,0,0'; $openFull.Background=Get-Brush '#6C63FF'; $openFull.Foreground='White'; $openFull.BorderThickness=0; $floatActions.Children.Add($openFull)|Out-Null
$closeFloat=New-Object Windows.Controls.Button; $closeFloat.Content='×'; $closeFloat.ToolTip='关闭安心灯'; $closeFloat.Width=24; $closeFloat.Height=22; $closeFloat.Margin='3,0,0,0'; $closeFloat.Background=Get-Brush '#2A3442'; $closeFloat.Foreground='White'; $closeFloat.BorderThickness=0; $floatActions.Children.Add($closeFloat)|Out-Null

$dragArea=New-Object Windows.Controls.StackPanel; $dragArea.Orientation='Horizontal'; $dragArea.Cursor='SizeAll'; $dragArea.Background=[Windows.Media.Brushes]::Transparent; $dragArea.ToolTip='按住这里可移动悬浮窗；双击打开完整界面'; $floatHeader.Children.Add($dragArea)|Out-Null
$overallDot=New-Object Windows.Shapes.Ellipse; $overallDot.Width=11; $overallDot.Height=11; $overallDot.Fill=Get-Brush $lampColors.unknown; $overallDot.Margin='0,3,6,0'; $dragArea.Children.Add($overallDot)|Out-Null
$floatTitle=New-Object Windows.Controls.TextBlock; $floatTitle.Text='Claude 安心灯'; $floatTitle.FontSize=15; $floatTitle.FontWeight='SemiBold'; $floatTitle.Foreground='White'; $dragArea.Children.Add($floatTitle)|Out-Null
$floatState=New-Object Windows.Controls.TextBlock; $floatState.Text='检查中…'; $floatState.Margin='7,2,0,0'; $floatState.FontSize=11; $floatState.Foreground=Get-Brush '#AEB7C4'; $dragArea.Children.Add($floatState)|Out-Null

$row=New-Object Windows.Controls.DockPanel; $floatRoot.Children.Add($row)|Out-Null
$grip=New-Object Windows.Controls.TextBlock; $grip.Text='⠿'; $grip.FontSize=16; $grip.Foreground=Get-Brush '#AEB7C4'
$grip.VerticalAlignment='Center'; $grip.Padding='1,0,4,0'; $grip.Cursor='SizeAll'; $grip.ToolTip='按住拖动，双击展开'
$grip.Visibility='Collapsed'; $row.Children.Add($grip)|Out-Null
$expand=New-Object Windows.Controls.Button; $expand.Content='＋'; $expand.Width=20; $expand.Height=20; $expand.ToolTip='展开安心灯'
$expand.Foreground='White'; $expand.Background=Get-Brush '#2A3442'; $expand.BorderThickness=0; $expand.Visibility='Collapsed'
[Windows.Controls.DockPanel]::SetDock($expand,'Right'); $row.Children.Add($expand)|Out-Null
$lampGrid=New-Object Windows.Controls.Primitives.UniformGrid; $lampGrid.Columns=7; $lampGrid.Margin='0,6,0,0'; $row.Children.Add($lampGrid)|Out-Null
foreach($category in $categoryOrder){
    $button=New-Object Windows.Controls.Button; $button.Tag=$category; $button.Background=[Windows.Media.Brushes]::Transparent; $button.BorderThickness=0; $button.Padding='1'; $button.Cursor='Hand'
    $stack=New-Object Windows.Controls.StackPanel; $button.Content=$stack
    $dot=New-Object Windows.Shapes.Ellipse; $dot.Width=13; $dot.Height=13; $dot.HorizontalAlignment='Center'; $dot.Fill=Get-Brush $lampColors.unknown; $stack.Children.Add($dot)|Out-Null
    $text=New-Object Windows.Controls.TextBlock; $text.Text=$categoryShort[$category]; $text.HorizontalAlignment='Center'; $text.Margin='0,2,0,0'; $text.FontSize=10; $text.Foreground=Get-Brush '#D7DCE3'; $stack.Children.Add($text)|Out-Null
    $button.ToolTip="$($categoryNames[$category])：等待检查。点击打开完整界面。"
    $button.Add_Click({Show-FullDashboard})
    $lampGrid.Children.Add($button)|Out-Null
    $script:lights[$category]=[pscustomobject]@{Button=$button;Dot=$dot;Label=$text}
}

function Save-LightPreferences {
    if($SelfTest){return}
    if($floating.IsVisible){
        $script:lightPreferences.left=[int]$floating.Left
        $script:lightPreferences.top=[int]$floating.Top
    }
    try{Write-ClaudePrivateState $script:lightPath $script:lightPreferences}
    catch{$historyButton.ToolTip='未能保存灯色记录或窗口位置。'}
}

function Set-LightLayout {
    $small=$script:lightPreferences.compact -and -not $script:watchAlert
    $main=if($small){'Collapsed'}else{'Visible'}
    $extra=if($small){'Visible'}else{'Collapsed'}
    $floatHeader.Visibility=$main
    $grip.Visibility=$extra; $expand.Visibility=$extra
    $lampGrid.Margin=if($small){'0'}else{'0,6,0,0'}
    $floating.Width=if($small){218}else{445}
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
    $history=$script:lightPreferences.history
    $lines=@('仅在本机保存灯色和时间。灰灯包括未知、未验证和不适用。','')
    if(-not $history.Count){$lines+='暂无记录。'}
    for($i=0;$i -lt $history.Count;$i++){
        $entry=$history[$i]
        $time=[DateTimeOffset]::FromUnixTimeSeconds($entry.utc).ToLocalTime().ToString('MM-dd HH:mm:ss')
        $letters=$entry.lamps
        $changed=@(for($j=0;$j -lt 7;$j++){
            if($i+1 -ge $history.Count -or $letters[$j] -ne $history[$i+1].lamps[$j]){
                $color=switch($letters[$j]){'G'{'绿'};'R'{'红'};default{'灰'}}
                $categoryShort[$categoryOrder[$j]]+$color
            }
        })
        $totals=@('G','R','U' | ForEach-Object {[regex]::Matches($letters,$_).Count})
        $lines+="$time   绿 $($totals[0]) · 红 $($totals[1]) · 灰 $($totals[2])    $($changed -join '，')"
    }
    return $lines -join [Environment]::NewLine
}

function Show-LightHistory {
    $dialog=New-Object Windows.Window
    $dialog.Title='安心灯 · 最近 30 次灯色变化'; $dialog.Width=640; $dialog.Height=465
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
        $floatState.Text=if($script:auditRunning){'检查中…'}else{'结果已失效，点击 ↻ 重试'}
        $floatState.ToolTip=$script:auditMessage
        $floatState.Foreground=Get-Brush '#AEB7C4'
        if(-not $script:auditRunning -and (Add-ClaudeLampHistory $script:lightPreferences 'UUUUUUU')){Save-LightPreferences}
        return
    }
    $red=0; $green=0; $gray=0; $signature=''
    foreach($category in $categoryOrder){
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
    $overall=if($red){'risk'}elseif($gray){'unknown'}else{'pass'}
    $overallDot.Fill=Get-Brush $lampColors[$overall]
    $floatState.Text=if($script:watchAlert){'代理异常，请检查'}elseif($script:auditRunning){'复查中 · 上次结果'}elseif($red){"$red 个红灯，需要处理"}elseif($gray){"$green 个绿灯，$gray 个灰灯"}elseif($script:latestReport.counts.confirmed){"7 个绿灯，含人工确认"}else{'7 类均有通过证据'}
    $floatState.Foreground=Get-Brush $(if($script:auditRunning -and -not $script:watchAlert){'#AEB7C4'}else{$lampColors[$overall]})
    $stamp=([datetime]$script:latestReport.generatedAt).ToLocalTime().ToString('HH:mm:ss')
    $auto=if($autoRefresh.IsChecked){'每 60 秒复查'}else{'自动复查已暂停'}
    $floatState.ToolTip="最近更新 $stamp · $auto · 人工确认 $($script:latestReport.counts.confirmed)"
    if(Add-ClaudeLampHistory $script:lightPreferences $signature){Save-LightPreferences}
}

function Update-AllViews {
    $testButton.IsEnabled=($null -ne $script:latestReport -and -not $script:auditRunning -and
        -not $script:testProcess -and [IO.File]::Exists($script:probePath) -and
        @($script:latestReport.checks | Where-Object {$_.id -eq 'proxy-listener' -and $_.status -eq 'pass'}).Count -eq 1)
    Update-FloatingWindow
    Update-FullDashboard
    Update-DetailPanel
}

function Reset-AuditView([string]$message){
    $script:egressSnapshot=$null
    $script:latestReport=$null
    $script:auditMessage=$message
    # Network evidence cannot survive a gap in observations.
    foreach($id in 'public-egress','kill-switch','dns-disconnect-test'){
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

function Run-Audit {
    param([switch]$WithEgress)
    if($script:auditRunning -or $script:shuttingDown){return}
    $script:egressRequested=[bool]($WithEgress -and -not $script:testProcess -and -not $SelfTest)
    $script:auditRunning=$true
    $script:watchInvalidated=$false
    $refresh.IsEnabled=$false; $refresh.Content='检查中…'; $floatRefresh.IsEnabled=$false
    try{
        $script:auditMessage='正在重新核对配置…'
        Update-AllViews
        $start=[Diagnostics.ProcessStartInfo]::new()
        $start.FileName=Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
        $start.Arguments="-NoLogo -NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$collector`" -Json"
        if($script:egressRequested){
            $start.Arguments+=' -CheckEgress'
            if($script:egressCountry){
                if($script:egressCountry -cnotmatch '\A[A-Z]{2}\z'){throw 'Invalid region'}
                $start.Arguments+=" -ExpectedCountry $script:egressCountry"
            }
        }
        if($ConfigPath){
            $file=(Get-Item -LiteralPath $ConfigPath -Force -ErrorAction Stop)
            if($file -isnot [IO.FileInfo] -or $file.FullName -match '["\x00-\x1f]'){throw 'Invalid config path.'}
            $start.Arguments+=" -ConfigPath `"$($file.FullName)`""
        }
        $start.WindowStyle='Hidden'; $start.CreateNoWindow=$true; $start.UseShellExecute=$false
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
        if($script:auditClock.Elapsed.TotalSeconds -ge 90){
            Stop-AuditChild
            Reset-AuditView '检查超过 90 秒，旧结果已失效。请重试。'
            return
        }
        if(-not $script:process.HasExited -or -not $script:stdout.IsCompleted -or -not $script:stderr.IsCompleted){return}
        if($script:process.ExitCode -ne 0 -or $script:stdout.IsFaulted -or $script:stderr.IsFaulted -or $script:stderr.Result){
            throw 'Collector failed.'
        }
        $report=$script:stdout.Result | ConvertFrom-Json -ErrorAction Stop
        Stop-AuditChild
        if($script:watchInvalidated){Run-Audit;return}
        $mode=if($script:egressRequested){'proxy-egress'}else{'offline-local'}
        if($report.schemaVersion -ne 3 -or -not $report.generatedAt -or $report.mode -ne $mode){throw 'Invalid collector output.'}
        $age=[DateTimeOffset]::UtcNow - [DateTimeOffset]$report.generatedAt
        if($age.TotalSeconds -ge 120 -or $age.TotalSeconds -lt -5){throw 'Stale report.'}
        $ids=@{}
        foreach($item in $report.checks){
            if(-not $item.id -or $ids.ContainsKey($item.id) -or $item.category -notin $categoryOrder){throw 'Invalid item.'}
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
        $script:egressSnapshot=$null
        $script:watchOwner=0
        $script:watchAlert='代理监听已消失或进程已退出，请暂缓使用并复查。'
        Set-LightLayout
        foreach($check in $script:latestReport.checks){
            if($check.id -eq 'proxy-listener'){
                $check.status='review'; $check.summary=$script:watchAlert; $check.evidence=@()
            }
            if($check.id -in 'public-egress','dns-disconnect-test','kill-switch'){
                $check.confirmationKey=''
                if($check.status -in 'risk','review'){continue}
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
    if(-not $testButton.IsEnabled -or $script:testProcess){return}
    try{
        $ps=Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\powershell.exe'
        $arguments="-NoLogo -NoProfile -STA -ExecutionPolicy RemoteSigned -File `"$script:probePath`" -FromDashboard"
        if($ConfigPath){
            $cfg=Get-Item -LiteralPath $ConfigPath -Force
            if($cfg -isnot [IO.FileInfo] -or $cfg.FullName -match '["\x00-\x1f]'){throw 'Invalid configuration path.'}
            $arguments+=" -ConfigPath `"$($cfg.FullName)`""
        }
        $script:testProcess=Start-Process -FilePath $ps -ArgumentList $arguments -WindowStyle Hidden -PassThru
        $testButton.IsEnabled=$false
    }catch{[Windows.MessageBox]::Show('无法打开断线测试。请检查脚本和配置文件。','Claude 安心检查','OK','Error')|Out-Null}
}

function Test-AuditFreshness {
    if(-not $script:latestReport){return}
    $age=[DateTimeOffset]::UtcNow - [DateTimeOffset]$script:latestReport.generatedAt
    if($age.TotalSeconds -ge 180 -or $age.TotalSeconds -lt -5){
        Reset-AuditView '上次检查已超过有效期或系统时间改变，请重新检查。'
        return
    }
    if($script:egressSnapshot){
        $age=([DateTimeOffset]::UtcNow-$script:egressSnapshot.stamp).TotalSeconds
        if($age -ge 180 -or $age -lt -5){Clear-EgressResult '出口检测结果已过期，请重新检查。'}
    }
    if($script:manualState.entries.Count){
        Sync-ClaudeSafetyConfirmations $script:latestReport $script:manualState
        if($script:manualState.dirty){Save-CurrentConfirmations; Update-AllViews}
    }
}

$refresh.Add_Click({Run-Audit})
$autoRefresh.Add_Click({Update-DetailPanel})
$floatRefresh.Add_Click({Run-Audit})
$openFull.Add_Click({Show-FullDashboard})
$compact.Add_Click({Switch-LightLayout ($compact.IsChecked -eq $true)})
$expand.Add_Click({Switch-LightLayout $false})
$historyButton.Add_Click({Show-LightHistory})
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
    $hintVisibility=if($cards.ActualHeight -lt 472){'Collapsed'}else{'Visible'}
    foreach($card in $cards.Children){if($card.Tag){$card.Tag.Visibility=$hintVisibility}}
})
$window.Add_Closing({param($sender,$eventArgs) if(-not $script:shuttingDown){$eventArgs.Cancel=$true; $sender.Hide()}})

if($SelfTest){
    $script:detailPanel=New-Object Windows.Controls.StackPanel
    $script:detailCategory='网络链路'
    try{
        Run-Audit
        while($script:auditRunning){Start-Sleep -Milliseconds 125; Receive-Audit}
        if(-not $script:latestReport){throw "$($script:auditMessage) $($script:testFailure)"}
        $size=$script:detailPanel.Children.Count
        if($cards.Children.Count -ne 7 -or $script:lights.Count -ne 7 -or $size -lt 1){throw 'Rendering check failed.'}
        $sampleCount=$script:latestReport.checks.Count
        if($script:egressAuto -or $script:egressRequested -or $script:latestReport.mode -ne 'offline-local' -or
            $script:testEgressControls.choice.SelectedValue -cne 'US' -or $script:testEgressControls.auto.IsChecked -or
            -not $script:testEgressControls.once.IsEnabled){throw 'Unexpected network defaults or missing controls'}
        # In-memory fixture only. SelfTest never passes -CheckEgress to a child.
        $fixture=($script:latestReport|ConvertTo-Json -Depth 8|ConvertFrom-Json)
        $fixture.mode='proxy-egress'
        $found=$fixture.checks | Where-Object id -eq 'public-egress'
        $found.automated=$true; $found.status='pass'; $found.source='egress'; $found.confirmationKey='a'*64
        Merge-EgressResult $fixture
        $copy=[pscustomobject]@{mode='offline-local';checks=@($found.PSObject.Copy())}
        $copy.checks[0].source='manual'; $copy.checks[0].status='unknown'
        Merge-EgressResult $copy
        if($copy.checks[0].status -ne 'pass' -or $copy.checks[0].source -ne 'egress'){throw 'Lost valid snapshot'}
        $copy.checks[0].confirmationKey='b'*64; $copy.checks[0].status='unknown'
        Merge-EgressResult $copy
        if($script:egressSnapshot -or $copy.checks[0].status -ne 'unknown'){throw 'Mismatched egress binding'}
        Merge-EgressResult $fixture
        $script:egressSnapshot.stamp=[DateTimeOffset]::UtcNow.AddSeconds(-181)
        Test-AuditFreshness
        if($script:egressSnapshot -or ($script:latestReport.checks | Where-Object id -eq 'public-egress').status -ne 'unknown'){
            throw 'Expired egress evidence retained'
        }
        $script:testEgressControls.choice.SelectedIndex=1
        if($script:egressCountry -ne ''){throw 'Display only selection failed'}
        $script:testEgressControls.choice.SelectedIndex=0
        if($script:egressCountry -ne 'US'){throw 'Country selection failed'}
        'PASS offline egress controls, default region, display only, stale and context-bound results'
        $script:watchAlert=''
        Switch-LightLayout $true
        if($floating.Width -ne 218 -or $floatHeader.Visibility -ne 'Collapsed' -or
            (Get-LightHistoryText) -notmatch '网络[红绿灰]'){throw 'Compact layout or history check failed.'}
        $script:wasListening=$true
        Set-ListenerPresence $false
        Set-ListenerPresence $true
        if($floating.Width -ne 445 -or $script:latestReport.readiness -ne 'hold' -or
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

$timer=New-Object Windows.Threading.DispatcherTimer
$timer.Interval=[TimeSpan]::FromSeconds(60)
$timer.Add_Tick({if($autoRefresh.IsChecked){Run-Audit -WithEgress:$script:egressAuto}})
$poll=New-Object Windows.Threading.DispatcherTimer
$poll.Interval=[TimeSpan]::FromMilliseconds(250)
$poll.Add_Tick({Receive-Audit})
$watch=New-Object Windows.Threading.DispatcherTimer
$watch.Interval=[TimeSpan]::FromSeconds(2)
$watch.Add_Tick({Watch-ClaudeListener})
$freshness=New-Object Windows.Threading.DispatcherTimer
$freshness.Interval=[TimeSpan]::FromSeconds(5)
$freshness.Add_Tick({Test-AuditFreshness})
$floating.Add_ContentRendered({
    Set-LightLayout
    Run-Audit
    if($Full){Show-FullDashboard}
})
try{
    $timer.Start(); $poll.Start(); $freshness.Start(); $watch.Start()
    $floating.ShowDialog()|Out-Null
}finally{
    $script:shuttingDown=$true
    $timer.Stop(); $poll.Stop(); $freshness.Stop(); $watch.Stop()
    if($script:testProcess){$script:testProcess.Dispose()}
    Stop-AuditChild
    if($window.IsVisible){$window.Close()}
    try{$script:singleInstanceMutex.ReleaseMutex()}catch{}
    $script:singleInstanceMutex.Dispose()
}
