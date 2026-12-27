#Requires -Version 5.1
# Pure state tests. No user profile, firewall, network or desktop access.
$ErrorActionPreference='Stop'
$skill=Join-Path (Split-Path $PSScriptRoot -Parent) 'claude-safety-check'
. (Join-Path $skill 'scripts\ClaudeSafetyState.ps1')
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
try{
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
