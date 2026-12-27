#Requires -Version 5.1
# Pure state tests. No user profile, firewall, network or desktop access.
$ErrorActionPreference='Stop'
$skill=Join-Path (Split-Path $PSScriptRoot -Parent) 'claude-safety-check'
. (Join-Path $skill 'scripts\ClaudeSafetyState.ps1')
. (Join-Path $skill 'scripts\Collector.Common.ps1')
function Assert-SafetyState([bool]$ok,[string]$label){
    if(-not $ok){throw "Failed: $label"}
    "PASS $label"
}
function New-SafetyFixture([string]$id='kill-switch'){
    [pscustomobject]@{profileId='1'*64;checks=@(
        [pscustomobject]@{id='automatic';automated=$true;blocking=$false;status='pass';confirmationKey=''},
        [pscustomobject]@{id=$id;automated=$false;blocking=$false;status='unknown';confirmationKey='2'*64}
    )}
}
$dir=Join-Path ([IO.Path]::GetTempPath()) ('ClaudeLightTest-'+[guid]::NewGuid().ToString('N'))
$path=Join-Path $dir 'current.json'
$uiPath=Join-Path $dir 'light.json'
$now=1700000000
& {
    function Get-ClaudeWatchMode {return $mode}
    function Read-ClaudeWatchFile($Name){if($broken){throw 'fixture'};return $sample}
    function Test-ClaudeWatchProcess($Number,$Ticks,$Names){return $Number -ne $dead}
    foreach($case in 'fresh','age','future','off','wrong','dead','browser','closing','waiting','bad','missing'){
        $sample=@{phase='watching';utc=$now;watcher=12;watchStart=1234L;browser=19;browserStart=4567L}
        $mode='on';$dead=0;$broken=$false
        $item=@{id='disconnect-close';status='pass';automated=$true;blocking=$false;summary=''}
        $report=@{checks=@($item);watchBinding=Get-ClaudeWatchBinding $sample}
        switch($case){
            'fresh'{$sample.utc-=15}
            'age'{$sample.utc-=16}
            'future'{$sample.utc++}
            'off'{$mode='off'}
            'wrong'{$sample.browserStart++}
            'dead'{$dead=$sample.watcher}
            'browser'{$dead=$sample.browser}
            'closing'{$sample.phase='closing'}
            'waiting'{$sample.phase='waiting'}
            'bad'{$broken=$true}
            'missing'{$report.watchBinding=''}
        }
        $changed=Revoke-ClaudeStaleWatch $report $now
        if($case -eq 'fresh'){
            Assert-SafetyState (-not $changed -and $item.status -eq 'pass') 'fresh bound live processes keep pass'
        }else{
            Assert-SafetyState ($changed -and $item.status -ne 'pass' -and $report.readiness -eq 'hold') "expired watch revoked $case"
            if($case -eq 'closing'){Assert-SafetyState ($item.status -eq 'review') 'close request needs attention'}
            Assert-SafetyState (-not (Revoke-ClaudeStaleWatch $report $now)) 'timer cannot promote a revoked watch'
            if($case -eq 'waiting'){
                $sample.phase='closing'
                Assert-SafetyState ((Revoke-ClaudeStaleWatch $report $now) -and $item.status -eq 'review') 'watcher closure after waiting is displayed immediately'
                $sample.phase='watching'
                Assert-SafetyState (-not (Revoke-ClaudeStaleWatch $report $now) -and $item.status -eq 'review') 'timer cannot restore a closed session'
            }
        }
    }
}
try{
    $loc=New-SafetyFixture 'windows-location'
    $state=New-ClaudeConfirmationState
    Sync-ClaudeSafetyConfirmations $loc $state $now
    Set-ClaudeSafetyConfirmation $loc $state $loc.checks[1] $true $now
    Save-ClaudeConfirmationState $path $state
    $state=Read-ClaudeConfirmationState $path
    $loc=New-SafetyFixture 'windows-location'
    Sync-ClaudeSafetyConfirmations $loc $state ($now+2591999)
    Assert-SafetyState ($loc.counts.confirmed -eq 1 -and $loc.counts.pass -eq 1 -and (Get-LampStatus $loc.checks) -eq 'pass') 'confirmed location survives restart but stays distinct'
    $loc.checks[0].status='review'
    Assert-SafetyState ((Get-LampStatus $loc.checks) -eq 'risk') 'manual switch check does not mask Firefox findings'
    Sync-ClaudeSafetyConfirmations $loc $state ($now+2592000)
    Assert-SafetyState ($loc.counts.confirmed -eq 0 -and $state.entries.Count -eq 0) 'location expires after thirty days'
    $loc=New-SafetyFixture 'windows-location'
    Set-ClaudeSafetyConfirmation $loc $state $loc.checks[1] $true $now
    $loc.checks[1].confirmationKey='3'*64
    Sync-ClaudeSafetyConfirmations $loc $state ($now+1)
    Assert-SafetyState ($loc.counts.confirmed -eq 0 -and $state.entries.Count -eq 0) 'new location state removes manual record'
    [IO.File]::Delete($path)
    $report=New-SafetyFixture
    $s=Read-ClaudeConfirmationState $path
    Sync-ClaudeSafetyConfirmations $report $s $now
    Assert-SafetyState ($report.readiness -eq 'incomplete' -and $report.counts.pass -eq 1 -and $report.counts.manual -eq 1) 'pending distinct from automatic'
    Assert-SafetyState ((Get-LampStatus $report.checks) -eq 'unknown') 'pending gray'
    $report.checks[1].blocking=$true
    Update-ClaudeSafetyReport $report
    Assert-SafetyState ($report.readiness -eq 'hold' -and $report.counts.blocking -eq 1) 'required unknown blocks'
    Set-ClaudeSafetyConfirmation $report $s $report.checks[1] $true $now
    Assert-SafetyState ($report.readiness -eq 'proceed-with-limits' -and $report.counts.pass -eq 1 -and
        $report.counts.confirmed -eq 1 -and $report.counts.manual -eq 0) 'human pass never added to automatic pass'
    Assert-SafetyState ((Get-LampStatus $report.checks) -eq 'pass') 'all confirmed'
    Save-ClaudeConfirmationState $path $s
    Assert-SafetyState ([IO.File]::Exists($path) -and -not $s.dirty) 'persist without secrets'
    $goodJson=[IO.File]::ReadAllText($path)
    foreach($case in @(('['+$goodJson+']'),$goodJson.Replace('"version":2','"version":"2"'))){
        [IO.File]::WriteAllText($path,$case)
        $bad=Read-ClaudeConfirmationState $path
        Assert-SafetyState ($bad.invalid -and $bad.entries.Count -eq 0) 'wrapped or untyped confirmation cannot pass'
    }
    [IO.File]::WriteAllText($path,$goodJson)
    $s=Read-ClaudeConfirmationState $path
    $report=New-SafetyFixture
    Sync-ClaudeSafetyConfirmations $report $s ($now+86399)
    Assert-SafetyState ($report.counts.confirmed -eq 1 -and -not $s.invalid) 'same context within network validity'
    Sync-ClaudeSafetyConfirmations $report $s ($now+86400)
    Assert-SafetyState ($report.counts.confirmed -eq 0 -and $s.entries.Count -eq 0 -and $s.expired) '24 hour expiry'
    Save-ClaudeConfirmationState $path $s
    $s=Read-ClaudeConfirmationState $path
    Assert-SafetyState ($s.entries.Count -eq 0 -and -not $s.invalid) 'atomic expiry persisted'
    foreach($id in 'kill-switch','dns-disconnect-test','public-egress'){
        $report=New-SafetyFixture $id
        Set-ClaudeSafetyConfirmation $report $s $report.checks[1] $true $now
        $report.checks[1].confirmationKey='3'*64
        Sync-ClaudeSafetyConfirmations $report $s $now
        $report.checks[1].confirmationKey='2'*64
        Sync-ClaudeSafetyConfirmations $report $s $now
        Assert-SafetyState ($report.counts.confirmed -eq 0 -and $s.entries.Count -eq 0) "$id changed context does not restore"
    }
    Set-ClaudeSafetyConfirmation $report $s $report.checks[1] $true $now
    $report.profileId='4'*64
    Sync-ClaudeSafetyConfirmations $report $s $now
    Assert-SafetyState ($report.counts.confirmed -eq 0 -and $s.entries.Count -eq 0) 'different profile invalidates human confirmation'
    Set-ClaudeSafetyConfirmation $report $s $report.checks[1] $true $now
    $report.checks[1].confirmationKey=''
    Sync-ClaudeSafetyConfirmations $report $s $now
    Assert-SafetyState ($report.counts.confirmed -eq 0 -and -not (Test-ClaudeConfirmationEligible $report $report.checks[1])) 'insufficient context disallows manual check'
    $report=New-SafetyFixture 'account-review'
    Sync-ClaudeSafetyConfirmations $report $s $now
    Set-ClaudeSafetyConfirmation $report $s $report.checks[1] $true $now
    Sync-ClaudeSafetyConfirmations $report $s ($now+2591999)
    Assert-SafetyState ($report.counts.confirmed -eq 1) 'non-network confirmation duration'
    Sync-ClaudeSafetyConfirmations $report $s ($now+2592000)
    Assert-SafetyState ($report.counts.confirmed -eq 0) '30 day expiry'
    Set-ClaudeSafetyConfirmation $report $s $report.checks[1] $true $now
    Sync-ClaudeSafetyConfirmations $report $s ($now-1)
    Assert-SafetyState ($report.counts.confirmed -eq 0) 'clock rollback invalidates future evidence'
    Set-ClaudeSafetyConfirmation $report $s $report.checks[1] $true $now
    Set-ClaudeSafetyConfirmation $report $s $report.checks[1] $false $now
    Assert-SafetyState ($report.counts.confirmed -eq 0) 'manual revoke'
    $previous=$report.checks[1]
    $report=New-SafetyFixture 'account-review'
    $blocked=$false
    try{Set-ClaudeSafetyConfirmation $report $s $previous $true $now}catch{$blocked=$true}
    Assert-SafetyState $blocked 'stale detail window rejected'
    $blocked=$false
    try{Set-ClaudeSafetyConfirmation $report $s $report.checks[0] $true $now}catch{$blocked=$true}
    Assert-SafetyState $blocked 'machine checks not confirmable'
    Set-ClaudeSafetyConfirmation $report $s $report.checks[1] $true $now
    $report.checks[1].status='risk'
    Sync-ClaudeSafetyConfirmations $report $s $now
    Assert-SafetyState ($report.counts.risk -eq 1 -and (Get-LampStatus $report.checks) -eq 'risk' -and $report.readiness -eq 'hold') 'risk wins over prior confirmation'
    $report.checks[1].status='review'
    Update-ClaudeSafetyReport $report
    Assert-SafetyState ($report.readiness -eq 'hold' -and $report.overall -eq 'review') 'review blocks'
    $report.checks[0].status='info'; $report.checks[1].status='na'
    Update-ClaudeSafetyReport $report
    Assert-SafetyState ($report.readiness -eq 'incomplete' -and (Get-LampStatus $report.checks) -eq 'unknown') 'na and info gray'
    foreach($content in '{"kill-switch":true}','invalid','{"version":2,"entries":false}'){
        [IO.File]::WriteAllText($path,$content)
        $s=Read-ClaudeConfirmationState $path
        Assert-SafetyState ($s.invalid -and $s.entries.Count -eq 0) 'legacy or malformed states never trusted'
    }
    foreach($id in 'account-review','connectors','external-content','plugin-access','external-link-test'){
        $full=New-SafetyFixture $id
        $state=New-ClaudeConfirmationState
        Sync-ClaudeSafetyConfirmations $full $state $now
        Set-ClaudeSafetyConfirmation $full $state $full.checks[1] $true $now
        $chat=New-SafetyFixture $id
        $chat | Add-Member -NotePropertyName chatOnly -NotePropertyValue $true
        $chat.checks[1].status='na';$chat.checks[1].automated=$true;$chat.checks[1].confirmationKey=''
        Sync-ClaudeSafetyConfirmations $chat $state ($now+60)
        Assert-SafetyState ($chat.counts.confirmed -eq 0 -and $chat.counts.na -eq 1 -and $state.entries[$id].utc -eq $now) "dormant $id is not accepted or renewed in chat"
        Sync-ClaudeSafetyConfirmations $full $state ($now+120)
        Assert-SafetyState ($full.counts.confirmed -eq 1) "full mode restores valid $id"
        Sync-ClaudeSafetyConfirmations $chat $state ($now+(Get-ClaudeConfirmationLifetime $chat.checks[1]))
        Assert-SafetyState ($state.entries.Count -eq 0) "dormant $id still expires"
    }
    $ui=Read-ClaudeLightPreferences $uiPath
    Assert-SafetyState ($ui.chatOnly -is [bool] -and -not $ui.chatOnly) 'new installations keep full checks'
    Assert-SafetyState ($ui.autoRefresh -and -not $ui.deepEvery5Minutes) 'new installations remain offline'
    foreach($inputText in '{"deepEvery5Minutes":"true","autoRefresh":true}','{"deepEvery5Minutes":true}',
             '{"deepEvery5Minutes":true,"autoRefresh":"false"}','[{"deepEvery5Minutes":true,"autoRefresh":true}]'){
        [IO.File]::WriteAllText($uiPath,$inputText)
        Assert-SafetyState (-not (Read-ClaudeLightPreferences $uiPath).deepEvery5Minutes) 'no implicit deep consent'
    }
    $ui.deepEvery5Minutes=$true; $ui.autoRefresh=$false; $ui.expectedCountry=''
    Write-ClaudePrivateState $uiPath $ui
    $loaded=Read-ClaudeLightPreferences $uiPath
    Assert-SafetyState ($loaded.deepEvery5Minutes -and -not $loaded.autoRefresh -and $loaded.expectedCountry -ceq '') 'remember deep opt-in, pause and display only'
    $loaded.autoRefresh=$true; $loaded.expectedCountry='US'
    Write-ClaudePrivateState $uiPath $loaded
    $loaded=Read-ClaudeLightPreferences $uiPath
    Assert-SafetyState ($loaded.deepEvery5Minutes -and $loaded.autoRefresh -and $loaded.expectedCountry -ceq 'US') 'restore auto deep and country'
    $cfg=@{Enabled=$true;Busy=$false;Testing=$false;Simple=$false;Deep=$true;LocalAt=0;DeepAt=0}
    $runs=@(foreach($tick in 0..600){
        $mode=Get-ClaudeScheduledAudit @cfg -Now $tick
        if($mode -ne 'wait'){
            "$tick-$mode"
            $cfg.LocalAt=$tick+60
            if($mode -eq 'deep'){$cfg.DeepAt=$tick+300}
        }
    })
    Assert-SafetyState (($runs -join ',') -eq '0-deep,60-local,120-local,180-local,240-local,300-deep,360-local,420-local,480-local,540-local,600-deep') 'ten minutes of local and network schedule'
    $cfg.Simple=$true
    Assert-SafetyState ((Get-ClaudeScheduledAudit @cfg -Now 660) -eq 'local') 'deep replaces simple requests'
    foreach($opt in 'Busy','Testing','Enabled'){
        $cfg[$opt]=-not $cfg[$opt]
        Assert-SafetyState ((Get-ClaudeScheduledAudit @cfg -Now 901) -eq 'wait') "wait on $opt"
        $cfg[$opt]=-not $cfg[$opt]
    }
    Assert-SafetyState ((Get-ClaudeScheduledAudit @cfg -Now 905) -eq 'deep') 'missed sampling slot advances once'
    $cfg.Deep=$false
    Assert-SafetyState ((Get-ClaudeScheduledAudit @cfg -Now 905) -eq 'simple') 'Cloudflare opt-in only'
    $cfg.Simple=$false
    Assert-SafetyState ((Get-ClaudeScheduledAudit @cfg -Now 905) -eq 'local') 'no consent local only'
    $up=New-SafetyFixture 'upstream-loss-test'
    $st=New-ClaudeConfirmationState
    Sync-ClaudeSafetyConfirmations $up $st $now
    Set-ClaudeSafetyConfirmation $up $st $up.checks[1] $true $now
    Sync-ClaudeSafetyConfirmations $up $st ($now+86401)
    Assert-SafetyState ($up.counts.confirmed -eq 1 -and $st.entries['upstream-loss-test'].utc -eq $now) 'same environment keeps original date'
    $up.checks[1].confirmationKey='4'*64
    Sync-ClaudeSafetyConfirmations $up $st ($now+86402)
    Assert-SafetyState ($up.counts.confirmed -eq 0 -and $st.entries.Count -eq 0) 'environment change needs fresh manual evidence'
    Save-ClaudeConfirmationState $path $st
    $st=Read-ClaudeConfirmationState $path
    $up.checks[1].confirmationKey='2'*64
    Sync-ClaudeSafetyConfirmations $up $st ($now+86403)
    Assert-SafetyState ($st.lastUpstreamUtc -eq $now -and $up.counts.confirmed -eq 0) 'a historical date is not a valid approval'
    Set-ClaudeSafetyConfirmation $up $st $up.checks[1] $true ($now+86404)
    Set-ClaudeSafetyConfirmation $up $st $up.checks[1] $false ($now+86405)
    Assert-SafetyState (-not $st.lastUpstreamUtc -and -not $st.entries.Count) 'explicit removal forgets the old confirmation'
    [IO.File]::WriteAllText($uiPath,'{"compact":true,"chatOnly":"true"}')
    $ui=Read-ClaudeLightPreferences $uiPath
    Assert-SafetyState ($ui.compact -and -not $ui.chatOnly) 'wrong preference type cannot skip checks'
    $ui.chatOnly=$true
    Assert-SafetyState (Add-ClaudeLampHistory $ui 'UUUUUUU' $now) 'initial lamp signature'
    Assert-SafetyState (-not (Add-ClaudeLampHistory $ui 'UUUUUUU' ($now+1))) 'deduplicate history'
    foreach($i in 1..40){
        $lamps=if($i%2 -eq 0){'GRUGRUG'}else{'UUUUUUU'}
        $null=Add-ClaudeLampHistory $ui $lamps ($now+$i)
    }
    $ui.compact=$true; $ui.left=-100; $ui.top=600
    Write-ClaudePrivateState $uiPath $ui
    $ui=Read-ClaudeLightPreferences $uiPath
    Assert-SafetyState ($ui.compact -and $ui.history.Count -eq 30 -and $ui.history[0].lamps -eq 'GRUGRUG') 'bounded anonymous change-only history'
    Assert-SafetyState ($ui.chatOnly -is [bool] -and $ui.chatOnly) 'saved chat-only preference reloaded'
    Assert-SafetyState (Add-ClaudeLampHistory $ui 'UGRU' ($now+50)) 'four chat lights'
    Assert-SafetyState (-not (Add-ClaudeLampHistory $ui 'UGRU' ($now+51))) 'deduplicate four lights'
    foreach($broken in 'GRU','GRUGU','GRUUGR','GGGX','grug','GGGGGGGG'){
        $rejected=$false
        try{$null=Add-ClaudeLampHistory $ui $broken ($now+52)}catch{$rejected=$true}
        Assert-SafetyState $rejected "reject malformed signature $broken"
    }
    Write-ClaudePrivateState $uiPath $ui
    $ui=Read-ClaudeLightPreferences $uiPath
    Assert-SafetyState ($ui.history.Count -eq 30 -and $ui.history[0].lamps -ceq 'UGRU' -and
        $ui.history[1].lamps -ceq 'GRUGRUG') 'chat and legacy full histories coexist'
    $primary=@{Left=0;Top=0;Right=1920;Bottom=1080}
    $second=@{Left=-1500;Top=0;Right=0;Bottom=680}
    $pos=Get-ClaudeLightBounds @($primary,$second) $ui 445 100
    Assert-SafetyState ($pos.left -eq -445 -and $pos.top -eq 580) 'fits second display'
    $pos=Get-ClaudeLightBounds @($primary) $ui 445 100
    Assert-SafetyState ($pos.left -eq 0 -and $pos.top -eq 600) 'disconnected display falls back to primary'
    $ui.top=$null
    $pos=Get-ClaudeLightBounds @($primary) $ui 445 100
    Assert-SafetyState ($pos.left -eq 1451 -and $pos.top -eq 956) 'default lower right'
}finally{
    foreach($f in $path,$uiPath){if([IO.File]::Exists($f)){[IO.File]::Delete($f)}}
    if([IO.Directory]::Exists($dir)){[IO.Directory]::Delete($dir)}
}
