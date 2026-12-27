#Requires -Version 5.1
# Shared report logic. Dot-sourcing this file and counting checks do not access disk.
function Update-ClaudeSafetyReport {
    param([Parameter(Mandatory)]$Report)
    $counts=[ordered]@{pass=0;confirmed=0;review=0;risk=0;unknown=0;info=0;na=0;manual=0;indeterminate=0;blocking=0}
    foreach($check in $Report.checks){
        if($check.automated -isnot [bool] -or $check.status -notin 'pass','review','risk','unknown','info','na'){
            throw 'Invalid safety report item.'
        }
        if(-not $check.automated -and $check.status -eq 'pass'){
            $counts.confirmed++
        }else{
            $counts[$check.status]++
        }
        if($check.status -eq 'unknown'){
            if($check.automated){$counts.indeterminate++}else{$counts.manual++}
            if($check.blocking){$counts.blocking++}
        }
    }
    $overall=if($counts.risk){'risk'}elseif($counts.review){'review'}elseif($counts.unknown){'unknown'}elseif($counts.pass+$counts.confirmed){'pass'}else{'info'}
    $readiness=if($counts.risk -or $counts.review -or $counts.blocking){'hold'}elseif($counts.unknown -or $overall -eq 'info'){'incomplete'}else{'proceed-with-limits'}
    if($Report -is [Collections.IDictionary]){
        $Report.counts=$counts; $Report.overall=$overall; $Report.readiness=$readiness
    }else{
        $Report | Add-Member -NotePropertyMembers @{counts=$counts;overall=$overall;readiness=$readiness} -Force
    }
}

function Get-LampStatus($items){
    if(@($items | Where-Object {$_.status -in 'risk','review'}).Count){return 'risk'}
    if(@($items | Where-Object {$_.status -notin 'pass','info','na'}).Count){return 'unknown'}
    if(@($items | Where-Object status -eq 'pass').Count){return 'pass'}
    return 'unknown'
}

# A full audit validates the dedicated profile and both process identities.
# Between audits the UI can revoke, but never grant, that proof.
function Get-ClaudeWatchBinding($State){
    foreach($name in 'watcher','watchStart','browser','browserStart'){
        if(($State.$name -isnot [int] -and $State.$name -isnot [long]) -or $State.$name -le 0){return ''}
    }
    return Get-ClaudeContextHash @('watch-v1',$State.watcher,$State.watchStart,$State.browser,$State.browserStart)
}

function Test-ClaudeWatchProcess([int]$Number,[long]$Ticks,[string[]]$Names){
    $p=[Diagnostics.Process]::GetProcessById($Number)
    try{return (-not $p.HasExited -and $p.ProcessName -in $Names -and $p.StartTime.ToUniversalTime().Ticks -eq $Ticks)}
    finally{$p.Dispose()}
}

function Revoke-ClaudeStaleWatch($Report,[long]$Now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()){
    if(-not $Report){return $false}
    $item=$Report.checks | Where-Object id -eq 'disconnect-close'
    if(-not $item -or ($item.status -ne 'pass' -and
        ($item.status -ne 'unknown' -or $Report.watchBinding -cnotmatch '\A[a-f0-9]{64}\z'))){return $false}
    $reason='监控已失联，暂缓使用。请手动关闭专用窗口，重新检查。'
    $status='unknown'
    try{
        $mode=Get-ClaudeWatchMode
        if($mode -eq 'off'){$reason='自动关窗已关闭。断线时请手动关闭专用窗口。'}
        elseif($mode -eq 'on'){
            $state=Read-ClaudeWatchFile status
            if($Report.watchBinding -cmatch '\A[a-f0-9]{64}\z' -and
               (Get-ClaudeWatchBinding $state) -ceq $Report.watchBinding -and
               ($state.utc -is [int] -or $state.utc -is [long]) -and
               $state.utc -ge ($Now-15) -and $state.utc -le $Now -and $state.phase -is [string]){
                if($state.phase -ceq 'closing'){$status='review';$reason='已请求关窗，请确认专用窗口已退出。'}
                elseif($state.phase -ceq 'waiting'){$reason='正在复核上游连接，暂缓使用。'}
                elseif($state.phase -ceq 'watching' -and
                       (Test-ClaudeWatchProcess $state.watcher $state.watchStart @('powershell','pwsh')) -and
                       (Test-ClaudeWatchProcess $state.browser $state.browserStart @('firefox'))){return $false}
            }
        }
    }catch{} # Unreadable evidence cannot preserve a previous pass.
    if($item.status -eq $status -and $item.summary -ceq $reason -and $item.blocking){return $false}
    $item.status=$status; $item.summary=$reason; $item.blocking=$true
    Update-ClaudeSafetyReport $Report
    return $true
}

function Get-ClaudeConfirmationLifetime($check){
    # This is a dated historical observation, valid only for the same bound environment.
    if($check.id -eq 'upstream-loss-test'){return [long]::MaxValue}
    if($check.id -in 'dns-disconnect-test','kill-switch','public-egress','external-link-test'){return 86400}
    return 2592000
}

function Test-ClaudeConfirmationEligible($Report,$Check){
    return (
        $Report.profileId -is [string] -and $Report.profileId -match '\A[0-9a-f]{64}\z' -and
        $Check.id -is [string] -and $Check.id -match '\A[a-z0-9-]{1,64}\z' -and
        $Check.automated -is [bool] -and -not $Check.automated -and
        $Check.status -in 'unknown','pass' -and
        $Check.confirmationKey -is [string] -and $Check.confirmationKey -match '\A[0-9a-f]{64}\z'
    )
}

function New-ClaudeConfirmationState {
    return @{profileId='';entries=@{};dirty=$false;invalid=$false;expired=$false;lastUpstreamUtc=0L}
}

function Read-ClaudeConfirmationState([string]$Path){
    $state=New-ClaudeConfirmationState
    if(-not [IO.File]::Exists($Path)){return $state}
    try{
        $file=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if($file.Length -gt 32768 -or $file.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Invalid state file.'}
        $raw=[IO.File]::ReadAllText($Path)
        if(-not $raw.TrimStart().StartsWith('{')){throw 'Invalid confirmation state.'}
        $saved=ConvertFrom-Json -InputObject $raw -ErrorAction Stop
        if($saved.version -isnot [int] -and $saved.version -isnot [long]){throw 'Unsupported version.'}
        if($saved.version -ne 2 -or $saved.profileId -isnot [string] -or
            $saved.profileId -notmatch '\A[0-9a-f]{64}\z' -or $saved.entries -isnot [array]){throw 'Unsupported confirmation state.'}
        $state.profileId=$saved.profileId
        if(($saved.lastUpstreamUtc -is [long] -or $saved.lastUpstreamUtc -is [int]) -and
            $saved.lastUpstreamUtc -gt 0 -and $saved.lastUpstreamUtc -le [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()){
            $state.lastUpstreamUtc=[long]$saved.lastUpstreamUtc
        }
        foreach($entry in $saved.entries){
            if($entry.id -isnot [string] -or $entry.id -notmatch '\A[a-z0-9-]{1,64}\z' -or
               $entry.key -isnot [string] -or $entry.key -notmatch '\A[0-9a-f]{64}\z' -or
               ($entry.utc -isnot [int64] -and $entry.utc -isnot [int]) -or
               $entry.utc -lt 1 -or $state.entries.ContainsKey($entry.id)){throw 'Malformed confirmation.'}
            $state.entries[$entry.id]=@{id=$entry.id;key=$entry.key;utc=[long]$entry.utc}
        }
    }catch{
        $state=New-ClaudeConfirmationState
        $state.invalid=$true
    }
    return $state
}

function Write-ClaudePrivateState([string]$Path,$Data){
    $dir=[IO.Path]::GetDirectoryName($Path)
    $null=[IO.Directory]::CreateDirectory($dir)
    foreach($folder in $dir,([IO.Path]::GetDirectoryName($dir))){
        if([IO.File]::GetAttributes($folder) -band [IO.FileAttributes]::ReparsePoint){throw 'Invalid state location.'}
    }
    $temp=Join-Path $dir ('check-'+[guid]::NewGuid().ToString('N')+'.tmp')
    $stream=[IO.File]::Open($temp,'CreateNew','Write','None')
    try{
        try{
            $bytes=[Text.Encoding]::UTF8.GetBytes(($Data | ConvertTo-Json -Depth 5 -Compress))
            $stream.Write($bytes,0,$bytes.Length)
        }finally{$stream.Dispose()}
        if([IO.File]::Exists($Path)){
            # A reader can briefly block replacement. Never delete the user's
            # original preferences or fall back to writing the target in place.
            for($attempt=1;$attempt -le 4;$attempt++){
                if([IO.File]::GetAttributes($Path) -band [IO.FileAttributes]::ReparsePoint){throw 'Invalid state file.'}
                try{[IO.File]::Replace($temp,$Path,[NullString]::Value);break}
                catch [IO.IOException]{
                    if($attempt -eq 4 -or -not [IO.File]::Exists($temp) -or -not [IO.File]::Exists($Path)){throw}
                    Start-Sleep -Milliseconds (100*$attempt)
                }
            }
        }else{[IO.File]::Move($temp,$Path)}
    }finally{if([IO.File]::Exists($temp)){[IO.File]::Delete($temp)}}
}

function Save-ClaudeConfirmationState([string]$Path,$State){
    if(-not $State.dirty){return}
    if($State.profileId -notmatch '\A[0-9a-f]{64}\z'){throw 'No confirmation profile.'}
    Write-ClaudePrivateState $Path ([ordered]@{version=2;profileId=$State.profileId;entries=@($State.entries.Values);lastUpstreamUtc=$State.lastUpstreamUtc})
    $State.dirty=$false; $State.invalid=$false
}

function Add-ClaudeLampHistory {
    param($State,[string]$Signature,[long]$Now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds())
    if($Signature -cnotmatch '\A(?:[GRU]{4}|[GRU]{7})\z'){throw 'Invalid lamp signature.'}
    if($State.history.Count -and $State.history[0].lamps -ceq $Signature){return $false}
    $State.history=@(@{utc=$Now;lamps=$Signature})+@($State.history | Select-Object -First 29)
    return $true
}

function Get-ClaudeScheduledAudit {
    param([double]$Now,[double]$LocalAt,[double]$DeepAt,[bool]$Enabled,
          [bool]$Busy,[bool]$Testing,[bool]$Simple,[bool]$Deep)
    if(-not $Enabled -or $Busy -or $Testing){return 'wait'}
    if($Deep -and $Now -ge $DeepAt){return 'deep'}
    if($Now -lt $LocalAt){return 'wait'}
    if($Simple -and -not $Deep){return 'simple'}
    return 'local'
}

function New-ClaudeLightPreferences {
    return @{compact=$false;chatOnly=$false;history=@();left=$null;top=$null
        autoRefresh=$true;deepEvery5Minutes=$false;expectedCountry='US'}
}

function Read-ClaudeLightPreferences([string]$Path){
    $ui=New-ClaudeLightPreferences
    if(-not [IO.File]::Exists($Path)){return $ui}
    try{
        $file=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if($file.Length -gt 16384 -or $file.Attributes -band [IO.FileAttributes]::ReparsePoint){return $ui}
        $raw=[IO.File]::ReadAllText($Path)
        if(-not $raw.TrimStart().StartsWith('{')){return $ui}
        $data=ConvertFrom-Json -InputObject $raw -ErrorAction Stop
        if($data.chatOnly -is [bool]){$ui.chatOnly=$data.chatOnly}
        if($data.compact -is [bool]){$ui.compact=$data.compact}
        foreach($coord in 'left','top'){
            if($null -ne $data.$coord -and [Math]::Abs([double]$data.$coord) -lt 100000){$ui[$coord]=[int]$data.$coord}
        }
        foreach($row in @($data.history | Select-Object -First 30)){
            if($row.lamps -is [string] -and $row.lamps -cmatch '\A(?:[GRU]{4}|[GRU]{7})\z' -and
                [long]$row.utc -gt 0 -and [long]$row.utc -le [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()){
                $ui.history+=@{utc=[long]$row.utc;lamps=$row.lamps}
            }
        }
        if($data.autoRefresh -is [bool]){$ui.autoRefresh=$data.autoRefresh}
        if($data.expectedCountry -is [string] -and $data.expectedCountry -cmatch '\A(?:[A-Z]{2})?\z'){
            $ui.expectedCountry=$data.expectedCountry
        }
        # A legacy preference or a string such as "true" must never enable network access.
        if($data.deepEvery5Minutes -is [bool] -and $data.autoRefresh -is [bool]){
            $ui.deepEvery5Minutes=$data.deepEvery5Minutes
        }
    }catch{}
    return $ui
}

function Get-ClaudeLightBounds {
    param([array]$Screens,$Preferences,[double]$Width,[double]$Height)
    $screen=$Screens[0]
    if($null -eq $Preferences.left -or $null -eq $Preferences.top){
        $x=$screen.Right-$Width-24; $y=$screen.Bottom-$Height-24
    }else{
        $x=[double]$Preferences.left; $y=[double]$Preferences.top
        foreach($area in $Screens){
            if($x -ge $area.Left -and $x -lt $area.Right -and $y -ge $area.Top -and $y -lt $area.Bottom){$screen=$area;break}
        }
    }
    return @{
        left=[math]::Max([double]$screen.Left,[math]::Min($x,([double]$screen.Right-$Width)))
        top=[math]::Max([double]$screen.Top,[math]::Min($y,([double]$screen.Bottom-$Height)))
    }
}

function Sync-ClaudeSafetyConfirmations {
    param($Report,$State,[long]$Now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds())
    if($Report.profileId -isnot [string] -or $Report.profileId -notmatch '\A[0-9a-f]{64}\z'){throw 'Invalid safety profile.'}
    if($State.profileId -ne $Report.profileId){
        if($State.lastUpstreamUtc){$State.lastUpstreamUtc=0L;$State.dirty=$true}
        if($State.entries.Count){$State.dirty=$true; $State.expired=$true; $State.entries.Clear()}
        $State.profileId=$Report.profileId
    }
    $accepted=@{}
    foreach($check in $Report.checks){
        # Keep unexpired out-of-scope confirmations dormant, without counting
        # them or renewing their lifetime. Full mode revalidates their keys.
        if($Report.chatOnly -is [bool] -and $Report.chatOnly -and $check.status -eq 'na' -and
            $check.id -in 'account-review','external-link-test','connectors','plugin-access','external-content'){
            $old=$State.entries[$check.id]
            if($old -and $old.utc -le $Now -and ($Now-$old.utc) -lt (Get-ClaudeConfirmationLifetime $check)){
                $accepted[$check.id]=$true
            }
            continue
        }
        # A manual check must never turn a machine finding into a pass.
        if($check.automated -or $check.status -notin 'pass','unknown'){continue}
        $check.status='unknown'
        $record=$State.entries[$check.id]
        if($record -and (Test-ClaudeConfirmationEligible $Report $check) -and $record.key -eq $check.confirmationKey -and
           $record.utc -le $Now -and ($Now-$record.utc) -lt (Get-ClaudeConfirmationLifetime $check)){
            $accepted[$check.id]=$true
            $check.status='pass'
        }
    }
    foreach($id in @($State.entries.Keys)){
        if(-not $accepted.ContainsKey($id)){
            if($id -eq 'upstream-loss-test' -and $State.entries[$id].utc -le $Now){
                $State.lastUpstreamUtc=$State.entries[$id].utc
            }
            $State.entries.Remove($id); $State.dirty=$true; $State.expired=$true
        }
    }
    Update-ClaudeSafetyReport -Report $Report
}

function Set-ClaudeSafetyConfirmation {
    param($Report,$State,$Check,[bool]$Confirmed,[long]$Now=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds())
    if($State.profileId -ne $Report.profileId -or -not (Test-ClaudeConfirmationEligible $Report $Check) -or
       -not @($Report.checks | Where-Object { [object]::ReferenceEquals($_,$Check) }).Count){throw 'Stale confirmation target.'}
    if($Confirmed){
        $State.entries[$Check.id]=@{id=$Check.id;key=$Check.confirmationKey;utc=$Now}
    }else{$State.entries.Remove($Check.id)}
    if($Check.id -eq 'upstream-loss-test'){$State.lastUpstreamUtc=0L}
    $State.dirty=$true
    Sync-ClaudeSafetyConfirmations -Report $Report -State $State -Now $Now
}
