#Requires -Version 5.1
<#
.SYNOPSIS
Install or restore the local Claude Safety skill from a reviewed release.
.DESCRIPTION
Preview by default. No downloads, proxy changes, Firefox configuration,
firewall commands, or sign-in. Use a trusted source for the whole package.
The manifest detects file changes but does not authenticate the author.
.EXAMPLE
.\Install-ClaudeSafety.ps1
.EXAMPLE
.\Install-ClaudeSafety.ps1 -Apply -DesktopShortcut
.EXAMPLE
.\Install-ClaudeSafety.ps1 -Rollback 20261226-111511-21a15a78b91841ac9e3ce53a5bce79ee
.EXAMPLE
.\Install-ClaudeSafety.ps1 -Rollback 20261226-111511-21a15a78b91841ac9e3ce53a5bce79ee -Apply
#>
[CmdletBinding(SupportsShouldProcess,DefaultParameterSetName='Install')]
param(
    [string]$CodexHome=$(if ($env:CODEX_HOME) {$env:CODEX_HOME} else {Join-Path $HOME '.codex'}),
    [Parameter(ParameterSetName='Install')][switch]$DesktopShortcut,
    [Parameter(Mandatory,ParameterSetName='Restore')]
    [ValidatePattern('^\d{8}-\d{6}-[a-fA-F0-9]{32}$')][string]$Rollback,
    [switch]$Apply
)
$ErrorActionPreference='Stop'

function Assert-SkillLocalPath([string]$Path) {
    if ($Path -notmatch '\A[A-Za-z]:\\[^":<>|?*\x00-\x1f]+\z' -or
        $Path -match '\\(?:\.{1,2}|[^\\]*[ .])(?:\\|$)' -or
        [IO.DriveInfo]::new([IO.Path]::GetPathRoot($Path)).DriveType -ne 'Fixed') {
        throw 'Use an absolute path on a local fixed drive.'
    }
    $current=[IO.Path]::GetFullPath($Path)
    while ($current -and $current.Length -gt 3) {
        if (Test-Path -LiteralPath $current -ErrorAction Stop) {
            $item=Get-Item -LiteralPath $current -Force -ErrorAction Stop
            if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Linked paths cannot be updated: $current"
            }
        }
        $current=[IO.Path]::GetDirectoryName($current)
    }
}

function Get-SkillHash([string]$Path) {
    Assert-SkillLocalPath $Path
    if (-not (Test-Path -LiteralPath $Path)) {return ''}
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {throw "Expected a regular file: $Path"}
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash
}

function Read-SkillManifest([string]$Manifest) {
    Assert-SkillLocalPath $Manifest
    $doc=Get-Content -Raw -LiteralPath $Manifest -Encoding UTF8 | ConvertFrom-Json
    if (-not ($doc.version -is [string]) -or $doc.version -notmatch '\A[A-Za-z0-9_.+-]{1,64}\z' -or
        $doc.files -isnot [pscustomobject]) {throw 'Invalid release manifest.'}
    $hashes=@{}
    foreach ($entry in $doc.files.PSObject.Properties) {
        $name=$entry.Name
        # Only release paths, never personal configuration, reports or state.
        if ($name -cnotmatch '\A(?:SKILL\.md|\.gitignore|(?:scripts|assets|agents|references|examples)/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-][A-Za-z0-9_.-]*\.(?:ps1|py|js|html|md|yaml|json))\z' -or
            $name -match '(?:^|/)(?:state/|backups/|reports/|config\.json$|manual-confirmations\.json$|(?:con|prn|aux|nul|com\d|lpt\d)[./])' -or
            $hashes.ContainsKey($name) -or $entry.Value -isnot [string] -or $entry.Value -notmatch '\A[0-9a-f]{64}\z') {
            throw "Invalid release file entry: $name"
        }
        $hashes[$name]=$entry.Value
    }
    if (-not $hashes.ContainsKey('SKILL.md')) {throw 'Missing SKILL.md in release.'}
    return [pscustomobject]@{Version=$doc.version; Hashes=$hashes}
}

function Set-SkillFile([string]$Path,[string]$Before,[string]$After,[string]$SourcePath) {
    if ((Get-SkillHash $Path) -ne $Before) {throw "A target file changed during the operation: $Path"}
    if (-not $After) {
        # Only remove a hash-matched file added by a prior install or this operation.
        if ($Before) {[IO.File]::Delete($Path)}
        return
    }
    if ((Get-SkillHash $SourcePath) -ne $After) {throw 'Unexpected change in release or backup.'}
    $folder=[IO.Path]::GetDirectoryName($Path)
    $null=[IO.Directory]::CreateDirectory($folder)
    $stage=Join-Path $folder ('.install-'+[guid]::NewGuid().ToString('N')+'.tmp')
    try {
        [IO.File]::Copy($SourcePath,$stage,$false)
        if ((Get-SkillHash $stage) -ne $After -or (Get-SkillHash $Path) -ne $Before) {
            throw "Staging verification failed: $Path"
        }
        # Real-time indexers can briefly hold a newly written file. Retry only
        # if both inputs still have their original hashes and have not moved.
        for ($attempt=0; $true; $attempt++) {
            try {
                if ($Before) {[IO.File]::Replace($stage,$Path,[NullString]::Value)}
                else {[IO.File]::Move($stage,$Path)}
                break
            } catch [IO.IOException] {
                if ($attempt -ge 4) {throw}
                Start-Sleep -Milliseconds (100*($attempt+1))
                if ((Get-SkillHash $stage) -ne $After -or (Get-SkillHash $Path) -ne $Before) {throw}
            }
        }
    } finally {
        if ([IO.File]::Exists($stage)) {[IO.File]::Delete($stage)}
    }
}

$CodexHome=$CodexHome.Replace('/','\').TrimEnd('\')
Assert-SkillLocalPath $CodexHome
$destination=Join-Path $CodexHome 'skills\claude-safety-check'
$backups=Join-Path $CodexHome 'backups\claude-safety-check'
$source=Join-Path $PSScriptRoot 'claude-safety-check'
foreach ($path in @($destination,$backups,$source)) {Assert-SkillLocalPath $path}
if ($destination -eq $source -or $destination.StartsWith($source+'\',[StringComparison]::OrdinalIgnoreCase) -or
    $source.StartsWith($destination+'\',[StringComparison]::OrdinalIgnoreCase)) {throw 'Run this from a separate release folder.'}
$manifest=Read-SkillManifest (Join-Path $PSScriptRoot 'release-manifest.json')
$version=$manifest.Version
$desired=$manifest.Hashes
$current=@{}
$rollbackFrom=@{}
$operation='Install'
$existing=Test-Path -LiteralPath (Join-Path $destination 'SKILL.md') -PathType Leaf
if ($existing) {$operation='Upgrade'}
if ($Rollback) {
    $operation='Rollback'
    $archive=Join-Path $backups $Rollback
    $recordPath=Join-Path $archive 'restore.json'
    Assert-SkillLocalPath $recordPath
    $record=Get-Content -Raw -LiteralPath $recordPath -Encoding UTF8 | ConvertFrom-Json
    if ($record.backupId -cne $Rollback -or $record.skill -cne 'claude-safety-check' -or
        $record.before -isnot [pscustomobject] -or $record.after -isnot [pscustomobject]) {
        throw 'Invalid rollback record.'
    }
    $source=Join-Path $archive 'files'
    $version="backup-$Rollback"
    $desired=@{}
    foreach ($entry in $record.before.PSObject.Properties) {
        $name=$entry.Name
        $after=$record.after.PSObject.Properties[$name].Value
        if (-not $manifest.Hashes.ContainsKey($name) -or $entry.Value -isnot [string] -or $after -isnot [string] -or
            $entry.Value -notmatch '\A(?:[0-9a-f]{64})?\z' -or $after -notmatch '\A(?:[0-9a-f]{64})?\z') {
            throw 'Incompatible rollback data. Use the release folder used for the update.'
        }
        $desired[$name]=$entry.Value
        $rollbackFrom[$name]=$after
    }
    if (-not $desired['SKILL.md'] -or $desired.Count -ne $manifest.Hashes.Count) {
        throw 'A complete previous release is required. Use the matching release folder.'
    }
    Write-Warning 'Rollback restores skill files only. Review the Firefox launcher and its protection requirements before using an older version.'
} elseif (-not $existing -and (Test-Path -LiteralPath $destination)) {
    if (Get-ChildItem -LiteralPath $destination -Force | Select-Object -First 1) {
        throw 'Destination has files but no SKILL.md. Inspect the directory before installing.'
    }
}
$shortcut=$null
if ($DesktopShortcut) {
    if (-not $desired['scripts/Install-DesktopShortcut.ps1'] -or -not $desired['scripts/Show-ClaudeSafetyDashboard.ps1']) {
        throw 'This release does not include a dashboard.'
    }
    $desktop=[Environment]::GetFolderPath('Desktop')
    $shortcut=Join-Path $desktop ('Claude '+[char]0x5B89+[char]0x5FC3+[char]0x68C0+[char]0x67E5+'.lnk')
    if (Test-Path -LiteralPath $shortcut) {
        Write-Warning 'Existing desktop shortcut retained.'
        $shortcut=$null
    }
}
$changed=@()
foreach ($name in ($desired.Keys | Sort-Object)) {
    if ($desired[$name] -and (Get-SkillHash (Join-Path $source $name)) -ne $desired[$name]) {
        throw "Source file missing or hash mismatch: $name"
    }
    $current[$name]=Get-SkillHash (Join-Path $destination $name)
    if ($Rollback -and $current[$name] -ne $rollbackFrom[$name]) {
        throw "Rollback stopped. Installed file differs from the expected release: $name"
    }
    if ($current[$name] -ne $desired[$name]) {$changed+=$name}
}
$result=[ordered]@{
    Action='Preview'; Operation=$operation; Version=$version; Destination=$destination
    Changed=$changed; Verified=$false; BackupId=$null; BackupPath=$null; NewDesktopShortcut=$shortcut
}
if (-not $Apply -or -not $PSCmdlet.ShouldProcess($destination,"$operation $($changed.Count) release files")) {
    return [pscustomobject]$result
}
$lock=[Threading.Mutex]::new($false,'Local\ClaudeSafety.SkillInstallation')
$held=$false
try {
    $held=$lock.WaitOne(0)
    if (-not $held) {throw 'Another Claude Safety installation is running.'}
    $backupFiles=$null
    if ($existing -and $changed.Count) {
        $id=(Get-Date -Format 'yyyyMMdd-HHmmss')+'-'+[guid]::NewGuid().ToString('N')
        $archive=Join-Path $backups $id
        $backupFiles=Join-Path $archive 'files'
        $null=[IO.Directory]::CreateDirectory($backupFiles)
        foreach ($name in $desired.Keys) {
            if (-not $current[$name]) {continue}
            $copy=Join-Path $backupFiles $name
            $null=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($copy))
            [IO.File]::Copy((Join-Path $destination $name),$copy,$false)
            if ((Get-SkillHash $copy) -ne $current[$name]) {throw "Backup verification failed: $name"}
        }
        $record=[ordered]@{skill='claude-safety-check';backupId=$id;before=$current;after=$desired}
        $record | ConvertTo-Json -Depth 5 | Out-File -LiteralPath (Join-Path $archive 'restore.json') -Encoding utf8 -NoClobber
        $result.BackupId=$id
        $result.BackupPath=$archive
    }
    $applied=@()
    try {
        foreach ($name in $changed) {
            Set-SkillFile (Join-Path $destination $name) $current[$name] $desired[$name] (Join-Path $source $name)
            $applied+=$name
        }
        foreach ($name in $desired.Keys) {
            if ((Get-SkillHash (Join-Path $destination $name)) -ne $desired[$name]) {throw "Post-install verification failed: $name"}
        }
    } catch {
        $failure=$_.Exception.Message
        [array]::Reverse($applied)
        $unrestored=@()
        foreach ($name in $applied) {
            try {
                $previous=if ($backupFiles) {Join-Path $backupFiles $name} else {''}
                Set-SkillFile (Join-Path $destination $name) $desired[$name] $current[$name] $previous
            } catch {$unrestored+=$name}
        }
        if ($unrestored.Count) {throw "Manual recovery needed: $($unrestored -join ', '). Backup: $($result.BackupPath). $failure"}
        throw "No release changes retained. $failure"
    }
    $result.Verified=$true
    $result.Action=if ($changed.Count) {$operation} else {'Unchanged'}
    if ($shortcut) {
        try {
            if (Test-Path -LiteralPath $shortcut) {throw 'Shortcut was created concurrently.'}
            $null=& (Join-Path $destination 'scripts/Install-DesktopShortcut.ps1')
            if (-not (Test-Path -LiteralPath $shortcut -PathType Leaf)) {throw 'Shortcut missing.'}
        } catch {
            $result.NewDesktopShortcut=$null
            Write-Warning "Skill verified. Could not create the dashboard shortcut. $($_.Exception.Message)"
        }
    }
    [pscustomobject]$result
} finally {
    if ($held) {$lock.ReleaseMutex()}
    $lock.Dispose()
}
