# Synthetic local profile, association and process fixtures. No external links.
$ErrorActionPreference='Stop'
$scripts=Join-Path (Split-Path $PSScriptRoot -Parent) 'claude-safety-check\scripts'
. (Join-Path $scripts 'Collector.Common.ps1')
. (Join-Path $scripts 'FirefoxGuard.ps1')
. (Join-Path $scripts 'LinkAudit.ps1')
function Assert-Link([bool]$Ok,[string]$Label) {
    if (-not $Ok) {throw "Failed: $Label"}
    "PASS $Label"
}

$root=Join-Path ([IO.Path]::GetTempPath()) ('Links-'+[guid]::NewGuid().ToString('N'))
$dir=Join-Path $root 'Mozilla\Firefox'
$profileDir=Join-Path $dir 'Profiles\privateSecret'
$profiles=Join-Path $dir 'profiles.ini'
$installs=Join-Path $dir 'installs.ini'
$saved=Join-Path $profileDir 'prefs.js'
$custom=Join-Path $profileDir 'user.js'
$old=$env:APPDATA
$testExe='C:\Program Files\Mozilla Firefox\firefox.exe'
$testEntry=[pscustomobject]@{Valid=$true;FirefoxPath=$testExe;ProfilePath=$profileDir}
$firefox=[pscustomobject]@{ProgId='FirefoxURL-AB123';Executable=$testExe;Effective=$true}
$choices=@{http=$firefox;https=$firefox}
$lockState='locked'
$command='"'+$testExe+'" --no-remote --profile "'+$profileDir+'" "https://private.invalid/?secret=123"'
$process=[pscustomobject]@{ExecutablePath=$testExe;CommandLine=$command}
$simulated=@($process)
$linkReads=@{association=0;defaults=0}
$defaultsReader=${function:Get-ClaudeLinkDefaults}
function Get-ClaudeLinkAssociation($Scheme) {$linkReads.association++;return $choices[$Scheme]}
function Get-ClaudeLinkDefaults($Directory) {$linkReads.defaults++; & $defaultsReader $Directory}
function Get-ClaudeLinkProcesses {return $simulated}
function Get-ClaudeFirefoxSession {return $lockState}
function Read-LinkFixture {Get-ClaudeLinkAudit -Entry $testEntry}
$null=New-Item -ItemType Directory -Path $profileDir -Force
try {
    $env:APPDATA=$root
    $profileIni=@('[General]','StartWithLastProfile=1','[Profile0]','Default=1','IsRelative=1','Path=Profiles/daily','[InstallAB123]','Default=Profiles/privateSecret')
    $installIni=@('[AB123]','Default=Profiles/privateSecret','[FF23]','Default=Profiles/daily')
    [IO.File]::WriteAllLines($profiles,[string[]]$profileIni)
    [IO.File]::WriteAllLines($installs,[string[]]$installIni)
    [IO.File]::WriteAllText($saved,'user_pref("intl.accept_languages", "zh-CN, zh, en-US, en");')
    $chat=Get-ClaudeLinkAudit -Entry $testEntry -ChatOnly
    Assert-Link ($linkReads.association -eq 0 -and $linkReads.defaults -eq 0) 'chat only skips both external link data sources'
    foreach ($skipped in $chat.Handler,$chat.DefaultProfile) {
        Assert-Link ($skipped.Status -eq 'na' -and $skipped.Summary -match '跳过' -and $skipped.Evidence -is [array] -and $skipped.Evidence.Count -eq 0) 'chat only has explicit skipped status without evidence'
    }
    Assert-Link ($chat.Binding -ceq '' -and $chat.Running.Status -eq 'pass' -and $chat.Languages.Evidence[0] -match 'zh-cn, zh, en-us, en') 'chat only retains process and language checks without link binding'
    $testEntry.Valid=$false
    $chat=Get-ClaudeLinkAudit -Entry $testEntry -ChatOnly
    Assert-Link ($chat.Handler.Status -eq 'na' -and $chat.DefaultProfile.Status -eq 'na' -and $chat.Running.Status -eq 'unknown' -and $chat.Languages.Status -eq 'unknown' -and $chat.Binding -ceq '') 'chat only retains unknowns on invalid entry'
    Assert-Link ($linkReads.association -eq 0 -and $linkReads.defaults -eq 0) 'invalid entry cannot trigger external link reads in chat only'
    $testEntry.Valid=$true
    $a=Read-LinkFixture
    Assert-Link ($linkReads.association -eq 2 -and $linkReads.defaults -eq 1) 'regular audit still inspects both associations and defaults'
    Assert-Link ($a.Handler.Status -eq 'pass' -and $a.Handler.Evidence.Count -eq 2) 'both effective handlers point to expected executable'
    Assert-Link ($a.DefaultProfile.Status -eq 'pass') 'install-specific default overrides legacy default'
    Assert-Link ($a.Running.Status -eq 'pass') 'quoted path, executable and lock match'
    Assert-Link ($a.Languages.Status -eq 'info' -and $a.Languages.Evidence[0] -match 'zh-cn, zh, en-us, en') 'only saved language tags exposed'
    Assert-Link ($a.Binding -match '\A[0-9a-f]{64}\z' -and (Read-LinkFixture).Binding -eq $a.Binding) 'confirmation binding stable'
    Assert-Link (($a | ConvertTo-Json -Depth 4) -notmatch 'privateSecret|private\.invalid|secret=|AB123|Program Files|Profiles') 'no IDs, file paths or command arguments in output'
    $initial=$a.Binding
    $choices.http=[pscustomobject]@{Effective=$true;ProgId='MSEdgeHTM';Executable='C:\Apps\msedge.exe'}
    $a=Read-LinkFixture
    Assert-Link ($a.Handler.Status -eq 'review' -and $a.Handler.Evidence[0] -match 'Edge' -and $a.Binding -ne $initial) 'mixed schemes and handler change'
    $choices.http=[pscustomobject]@{Effective=$true;ProgId='FirefoxURL-AB123';Executable='C:\Other\firefox.exe'}
    Assert-Link ((Read-LinkFixture).Handler.Status -eq 'review') 'different Firefox binary'
    $choices.http=[pscustomobject]@{Effective=$false;ProgId='FirefoxURL-AB123';Executable=''}
    $a=Read-LinkFixture
    Assert-Link ($a.Handler.Status -eq 'unknown' -and -not $a.Binding) 'registry alone does not establish effective executable'
    $choices.http=[pscustomobject]@{Effective=$false;ProgId='ChromeHTML';Executable=''}
    $a=Read-LinkFixture
    Assert-Link ($a.Handler.Status -eq 'review' -and -not $a.Binding) 'non-Firefox registration prompts review without binding'
    $choices.http=$firefox
    $choices.https=$null
    Assert-Link ((Read-LinkFixture).Handler.Status -eq 'unknown') 'unavailable shell data'
    $choices.https=$firefox
    [IO.File]::WriteAllLines($installs,[string[]]@('[AB123]','Default=Profiles/daily'))
    $a=Read-LinkFixture
    Assert-Link ($a.DefaultProfile.Status -eq 'unknown' -and -not $a.Binding) 'inconsistent install defaults'
    [IO.File]::WriteAllLines($profiles,[string[]]$profileIni[0..5])
    $a=Read-LinkFixture
    Assert-Link ($a.DefaultProfile.Status -eq 'review' -and $a.Binding -ne $initial) 'ordinary profile by default'
    [IO.File]::Delete($installs)
    Assert-Link ((Read-LinkFixture).DefaultProfile.Status -eq 'review') 'legacy default fallback'
    [IO.File]::WriteAllLines($profiles,[string[]]@('[General]','StartWithLastProfile=0','[Profile1]','Default=1','IsRelative=0',('Path='+$profileDir)))
    Assert-Link ((Read-LinkFixture).DefaultProfile.Status -eq 'info') 'explicit profile chooser'
    [IO.File]::Delete($profiles)
    $a=Read-LinkFixture
    Assert-Link ($a.DefaultProfile.Status -eq 'unknown' -and -not $a.Binding) 'no defaults cannot support binding'
    [IO.File]::WriteAllLines($profiles,[string[]]$profileIni)
    $process.CommandLine='"'+$testExe+'" --profile '+$profileDir
    if ($profileDir -notmatch '\s') {
        Assert-Link ((Read-LinkFixture).Running.Status -eq 'pass') 'unquoted explicit profile without whitespace'
    }
    $process.CommandLine='"'+$testExe+'" -profile "'+$profileDir+'"'
    Assert-Link ((Read-LinkFixture).Running.Status -eq 'pass') 'single dash profile'
    $process.CommandLine=$command+' --profile "C:\Other"'
    Assert-Link ((Read-LinkFixture).Running.Status -eq 'unknown') 'ambiguous profile options'
    $process.CommandLine=$command
    $lockState='other'
    $a=Read-LinkFixture
    Assert-Link ($a.Running.Status -eq 'unknown' -and -not $a.Binding) 'profile command without lock is unverified'
    $process.CommandLine='"'+$testExe+'" "https://private.invalid/--profile"'
    Assert-Link ((Read-LinkFixture).Running.Status -eq 'review') 'ordinary windows only'
    $lockState='locked'
    Assert-Link ((Read-LinkFixture).Running.Status -eq 'unknown') 'lock without dedicated process'
    $process.CommandLine=$command
    $process.ExecutablePath='C:\Wrong\firefox.exe'
    Assert-Link ((Read-LinkFixture).Running.Status -eq 'review') 'mismatched executable'
    $process.ExecutablePath=$testExe
    $simulated=@($process,[pscustomobject]@{CommandLine='firefox.exe -contentproc --profile C:\Other';ExecutablePath=$testExe})
    Assert-Link ((Read-LinkFixture).Running.Status -eq 'pass') 'content child excluded'
    $simulated=@([pscustomobject]@{CommandLine=$null;ExecutablePath=$testExe})
    Assert-Link ((Read-LinkFixture).Running.Status -eq 'unknown') 'missing command line'
    $simulated=@()
    $lockState='idle'
    Assert-Link ((Read-LinkFixture).Running.Status -eq 'info') 'closed browser counted as idle'
    [IO.File]::WriteAllText($custom,'user_pref("intl.accept_languages", "en-US");')
    Assert-Link ((Read-LinkFixture).Languages.Status -eq 'unknown') 'conflicting preferences'
    [IO.File]::WriteAllText($custom,'// user_pref("intl.accept_languages", "en-US");')
    Assert-Link ((Read-LinkFixture).Languages.Status -eq 'info') 'commented preference ignored'
    [IO.File]::WriteAllText($saved,'user_pref("intl.accept_languages", "privateSecret.example.invalid");')
    $a=Read-LinkFixture
    Assert-Link ($a.Languages.Status -eq 'unknown' -and ($a | ConvertTo-Json -Depth 4) -notmatch 'privateSecret') 'unsafe language text redacted'
    $testEntry.Valid=$false
    $a=Read-LinkFixture
    Assert-Link ($a.Languages.Status -eq 'unknown' -and $a.DefaultProfile.Status -eq 'unknown' -and -not $a.Binding) 'invalid entry cannot authorize profile reads'
} finally {
    $env:APPDATA=$old
    foreach ($file in $profiles,$installs,$saved,$custom) {if ([IO.File]::Exists($file)) {[IO.File]::Delete($file)}}
    foreach ($folder in $profileDir,(Split-Path $profileDir),$dir,(Split-Path $dir),$root) {[IO.Directory]::Delete($folder)}
}
