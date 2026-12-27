# Offline regression fixtures. No firewall change, launch, network or desktop write.
$ErrorActionPreference='Stop'
$skill=Join-Path (Split-Path $PSScriptRoot -Parent) 'claude-safety-check'
$scripts=Join-Path $skill 'scripts'
$launcher=Join-Path $scripts 'Open-ClaudeSafe.ps1'
. (Join-Path $scripts 'FirefoxGuard.ps1')
function Assert-Entry([bool]$ok, [string]$label) {
    if (-not $ok) { throw "Failed: $label" }
    "PASS $label"
}
$dir=Join-Path ([IO.Path]::GetTempPath()) ('Claude entry '+[guid]::NewGuid().ToString('N'))
$prof=Join-Path $dir 'Claude dedicated'
$js=Join-Path $prof 'user.js'
$oldAppData=$env:APPDATA
$ini=Join-Path $dir 'Mozilla\Firefox\profiles.ini'
$iniRoot=Split-Path $ini
$browser=Join-Path $dir 'Mozilla Firefox\Firefox.exe'
$template=[IO.File]::ReadAllText((Join-Path $skill 'assets\firefox\user.js')).Replace('__PROXY_PORT__','7892')
try {
    $env:APPDATA=$dir
    $null=[IO.Directory]::CreateDirectory($iniRoot)
    Assert-Entry (Test-ClaudeFirefoxProfilePath $prof -AllowNew) 'fresh absolute dedicated path allowed'
    Assert-Entry (-not (Test-ClaudeFirefoxProfilePath $prof)) 'fresh path is not a provisioned profile'
    Assert-Entry (-not (Test-ClaudeFirefoxProfilePath '..\daily' -AllowNew)) 'relative path rejected'
    Assert-Entry (-not (Test-ClaudeFirefoxProfilePath '\\server\share\daily' -AllowNew)) 'UNC paths rejected'
    $null=[IO.Directory]::CreateDirectory($prof)
    [IO.File]::WriteAllText($js,'// unrelated user settings')
    Assert-Entry (-not (Test-ClaudeFirefoxProfilePath $prof -AllowNew)) 'existing user preferences not managed'
    [IO.File]::WriteAllText($js,$template)
    Assert-Entry (Test-ClaudeFirefoxProfilePath $prof) 'dedicated custom profile'
    [IO.File]::WriteAllText($ini,"[Profile0]`nIsRelative=0`nPath=$prof")
    Assert-Entry (-not (Test-ClaudeFirefoxProfilePath $prof -AllowNew)) 'registered profile rejected'
    [IO.File]::WriteAllText($ini,"[InstallExample]`nDefault=../../Claude dedicated")
    Assert-Entry (-not (Test-ClaudeFirefoxProfilePath $prof -AllowNew)) 'normal Firefox default rejected'
    [IO.File]::WriteAllText($ini,"[Profile0]`nName=default`nPath=Profiles/default")
    Assert-Entry (-not (Test-ClaudeFirefoxBinary $browser)) 'missing Firefox rejected'
    Assert-Entry (-not (Test-ClaudeFirefoxBinary (Get-ClaudeWindowsPowerShell))) 'other binary rejected'
    $blocked=& $launcher -FirefoxPath $browser -ProfilePath $prof -CheckOnly -RequireFirewall
    Assert-Entry ($blocked.Status -ne 'pass') 'check only refuses missing browser'
    $listener=[pscustomobject]@{LocalPort=7892;LocalAddress='127.0.0.1';OwningProcess=6789}
    Assert-Entry ((Get-ClaudeProxyListener -Port 7892 -Listeners @()).Status -eq 'review') 'missing listener'
    Assert-Entry ((Get-ClaudeProxyListener -Port 7892 -Listeners @($listener,$listener)).Status -eq 'review') 'ambiguous listeners'
    $listener.LocalAddress='0.0.0.0'
    Assert-Entry ((Get-ClaudeProxyListener -Port 7892 -Listeners @($listener)).Status -eq 'review') 'all interfaces rejected'
    $listener.LocalAddress='127.0.0.1'
    $wrong=[pscustomobject]@{ProcessName='AnotherApp';Path=(Join-Path $dir 'DigilinkCore.exe')}
    function Get-Process {return $wrong}
    Assert-Entry ((Get-ClaudeProxyListener -Port 7892 -Listeners @($listener)).Status -eq 'review') 'wrong proxy process'
    $wrong.ProcessName='DigilinkCore'
    Assert-Entry ((Get-ClaudeProxyListener -Port 7892 -Listeners @($listener)).Status -eq 'review') 'same name wrong directory'
    $wrong.Path=''
    Assert-Entry ((Get-ClaudeProxyListener -Port 7892 -Listeners @($listener)).Status -eq 'unknown') 'unreadable proxy process path'
    $line=New-ClaudeFirefoxArguments -LauncherPath $launcher -FirefoxPath $browser -ProfilePath $prof -RequireFirewall
    Assert-Entry ($line.Contains('-ExecutionPolicy RemoteSigned') -and $line.Contains('-RequireFirewall') -and -not $line.Contains('https:')) 'guarded command line'
    $fakeEntry=[pscustomobject]@{TargetPath=(Get-ClaudeWindowsPowerShell);Arguments=$line;WorkingDirectory=$scripts}
    function Get-ClaudeShortcutFields {return $fakeEntry}
    Assert-Entry (-not (Get-ClaudeFirefoxShortcutStatus).Valid) 'shortcut missing Firefox'
    function Test-ClaudeFirefoxBinary {return $true}
    $valid=Get-ClaudeFirefoxShortcutStatus
    Assert-Entry ($valid.Valid -and $valid.RequireFirewall -and $valid.ProfilePath -eq $prof -and $valid.FirefoxPath -eq $browser) 'custom guarded paths bound'
    Assert-Entry (-not (Get-ClaudeFirefoxShortcutStatus -ProfilePath (Join-Path $dir 'other')).Valid) 'wrong expected profile'
    $fakeEntry.Arguments=$line+' -LocalCheck'
    Assert-Entry (-not (Get-ClaudeFirefoxShortcutStatus).Valid) 'unexpected extra switch'
    $fakeEntry.Arguments=$line.Replace(' -NonInteractive',' -NoExit')
    Assert-Entry (-not (Get-ClaudeFirefoxShortcutStatus).Valid) 'unexpected prefix'
    $fakeEntry.Arguments=$line
    $fakeEntry.TargetPath=$browser
    Assert-Entry (-not (Get-ClaudeFirefoxShortcutStatus).Valid) 'untrusted target'
    $fakeEntry.Arguments='--no-remote --profile "'+$prof+'" https://claude.ai/'
    Assert-Entry (-not (Get-ClaudeFirefoxShortcutStatus).Valid) 'legacy entry never counted as guarded'
    $policyStatus='pass'
    $proxyStatus='pass'
    function Get-ProxyOnlyRuntimeCoverage {return [pscustomobject]@{Status=$policyStatus}}
    function Get-ClaudeProxyListener {return [pscustomobject]@{Status=$proxyStatus;Reason='mock'}}
    function Get-ClaudeFirefoxSession {return 'locked'}
    $argsForCheck=@{FirefoxPath=$browser;ProfilePath=$prof;RequireFirewall=$true}
    $check=Get-ClaudeLaunchCheck @argsForCheck
    Assert-Entry ($check.Status -eq 'pass' -and $check.Session -eq 'locked' -and $check.Proxy -eq 'pass' -and $check.Firewall -eq 'pass') 'locked sessions still audited'
    Assert-Entry ($check.StartPage -ceq 'https://ip.net.coffee/claude/') 'preflight destination is the requested IP check'
    Assert-Entry (-not (Get-ClaudeLaunchCheck @argsForCheck -LocalCheck).StartPage) 'local diagnostics have no remote destination'
    $oldTemplate=($template -creplace '(?m)^user_pref\("browser\.sessionstore\.resume_[a-z_]+", false\);\r?\n','').Replace('https://ip.net.coffee/claude/','https://claude.ai/')
    [IO.File]::WriteAllText($js,$oldTemplate)
    Assert-Entry ((Get-ClaudeLaunchCheck @argsForCheck).Status -eq 'review') 'legacy startup stops before Firefox opens'
    $upgraded=Get-ClaudeStartupUpdate -Current $oldTemplate -Template $template
    Assert-Entry ($upgraded -ceq $template) 'only startup settings migrated'
    $commented="// keep this comment`r`n"+($oldTemplate.Replace('7892','8888') -replace '\r?\n',"`r`n")
    $repaired=Get-ClaudeStartupUpdate -Current $commented -Template $template.Replace('7892','8888')
    Assert-Entry ($repaired -ceq ("// keep this comment`r`n"+($template.Replace('7892','8888') -replace '\r?\n',"`r`n"))) 'port, comments and CRLF preserved'
    Assert-Entry ((Get-ClaudeStartupUpdate -Current $template -Template $template) -ceq $template) 'migration is idempotent'
    foreach($bad in @($oldTemplate.Replace('https://claude.ai/','https://example.invalid/'),$oldTemplate.Replace('7892','1234'),($oldTemplate+"`n"+'user_pref("geo.enabled", true);'))){
        $rejected=$false
        try{$null=Get-ClaudeStartupUpdate -Current $bad -Template $template}catch{$rejected=$true}
        Assert-Entry $rejected 'nonstandard legacy file is preserved'
    }
    [IO.File]::WriteAllText($js,$template)
    $saved=Join-Path $prof 'prefs.js'
    [IO.File]::WriteAllText($saved,'user_pref("browser.startup.homepage", "https://claude.ai/");')
    Assert-Entry ((Get-ClaudeLaunchCheck @argsForCheck).Status -eq 'pass') 'saved old homepage does not block applying the new user.js'
    [IO.File]::Delete($saved)
    $proxyStatus='review'
    Assert-Entry ((Get-ClaudeLaunchCheck @argsForCheck).Status -eq 'review') 'proxy mismatch blocks launch'
    $proxyStatus='pass'
    foreach ($policyStatus in 'review','unknown','absent') {
        Assert-Entry ((Get-ClaudeLaunchCheck @argsForCheck).Status -ne 'pass') "required policy blocks $policyStatus"
    }
    $argsForCheck.RequireFirewall=$false
    Assert-Entry ((Get-ClaudeLaunchCheck @argsForCheck).Status -eq 'pass') 'explicit optional firewall may be absent'
    $policyStatus='review'
    Assert-Entry ((Get-ClaudeLaunchCheck @argsForCheck).Status -ne 'pass') 'optional firewall must be valid if present'
    $policyStatus='pass'
    [IO.File]::WriteAllText($js,$template.Replace('peerconnection.enabled", false','peerconnection.enabled", true'))
    Assert-Entry ((Get-ClaudeLaunchCheck @argsForCheck).Status -eq 'review') 'unexpected WebRTC blocks remote launch'
    Assert-Entry ((Get-ClaudeLaunchCheck @argsForCheck -LocalCheck).Status -eq 'local') 'local diagnostics do not claim remote pass'
} finally {
    $env:APPDATA=$oldAppData
    foreach ($path in $js,$ini,(Join-Path $prof 'prefs.js')) {if ([IO.File]::Exists($path)){[IO.File]::Delete($path)}}
    foreach ($folder in $prof,$iniRoot,(Split-Path $iniRoot),$dir) {if ([IO.Directory]::Exists($folder)){[IO.Directory]::Delete($folder)}}
}
