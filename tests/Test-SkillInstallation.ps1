#Requires -Version 5.1
# Entirely local fixture. No desktop creation, network, browser or firewall calls.
$ErrorActionPreference='Stop'
$sourceRoot=Split-Path -Parent $PSScriptRoot
$parent=(Resolve-Path -LiteralPath ([IO.Path]::GetTempPath())).ProviderPath.TrimEnd('\')
$id='ClaudeSafetyInstallerTest-'+[guid]::NewGuid().ToString('N')
$temp=Join-Path $parent $id
$package=Join-Path $temp 'release folder'
$src=Join-Path $package 'claude-safety-check'
$testHome=Join-Path $temp 'test Codex home'
$target=Join-Path $testHome 'skills\claude-safety-check'
$entry=Join-Path $package 'Install-ClaudeSafety.ps1'
$manifest=Join-Path $package 'release-manifest.json'
$saved=$env:CODEX_HOME

function Assert-InstallCase([bool]$Ok,[string]$Name) {
    if (-not $Ok) {throw "Install test failed: $Name"}
    "PASS $Name"
}
function Assert-InstallStop([scriptblock]$Action,[string]$Pattern,[string]$Name) {
    try {& $Action | Out-Null}
    catch {
        if ($_.Exception.Message -notmatch $Pattern) {throw}
        "PASS $Name"
        return
    }
    throw "Expected installer failure: $Name"
}
function New-TestFile([string]$Path,[string]$Content) {
    $null=[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($Path))
    [IO.File]::WriteAllText($Path,$Content)
}
function New-ManifestFixture([string]$Version,[hashtable]$Files) {
    $hashes=@{}
    foreach ($name in $Files.Keys) {
        $path=Join-Path $src $name
        New-TestFile $path $Files[$name]
        $hashes[$name]=(Get-FileHash -LiteralPath $path).Hash
    }
    [ordered]@{version=$Version;files=$hashes} | ConvertTo-Json | Set-Content -LiteralPath $manifest -Encoding UTF8
}
try {
    $env:CODEX_HOME=$testHome
    $null=New-Item -ItemType Directory -Path $src -Force
    [IO.File]::Copy((Join-Path $sourceRoot 'Install-ClaudeSafety.ps1'),$entry,$false)
    $v1=@{'SKILL.md'='initial';'scripts/example.ps1'='# v1';'assets/firefox/user.js'='// js';'.gitignore'='private'}
    $v2=$v1.Clone()
    $v2['SKILL.md']='updated'
    $v2['scripts/example.ps1']='# v2'
    $v2['scripts/probe/check.py']='# added'
    New-ManifestFixture '1.0' $v1
    New-TestFile (Join-Path $src 'state/manual-confirmations.json') 'source-state'
    New-TestFile (Join-Path $src 'scripts/unlisted.ps1') 'unlisted'
    $preview=& $entry
    $whatif=& $entry -Apply -WhatIf
    Assert-InstallCase ($preview.Action -eq 'Preview' -and $whatif.Action -eq 'Preview' -and -not (Test-Path -LiteralPath $testHome)) 'default preview and WhatIf leave target untouched'
    $first=& $entry -Apply
    Assert-InstallCase ($first.Verified -and $first.Action -eq 'Install' -and $first.Changed.Count -eq 4 -and -not $first.BackupId) 'install in a clean CODEX_HOME'
    Assert-InstallCase (-not (Test-Path -LiteralPath (Join-Path $target 'state')) -and
        -not (Test-Path -LiteralPath (Join-Path $target 'scripts/unlisted.ps1'))) 'release allowlist excludes unrelated source files'
    $again=& $entry -Apply -CodexHome $testHome
    Assert-InstallCase ($again.Action -eq 'Unchanged' -and -not $again.BackupId) 'repeat install does not overwrite or back up unchanged files'
    $state=Join-Path $target 'state/manual-confirmations.json'
    $config=Join-Path $target 'config.json'
    $extra=Join-Path $target 'private.md'
    $skill=Join-Path $target 'SKILL.md'
    New-TestFile $state 'user-state'
    New-TestFile $config 'user-config'
    New-TestFile $extra 'unmanaged'
    New-ManifestFixture '2.0' $v2
    $lock=[IO.File]::Open($skill,'Open','Read','Read')
    try {
        Assert-InstallStop {& $entry -Apply} 'No release changes retained' 'locked target aborts update'
    } finally {$lock.Dispose()}
    Assert-InstallCase ([IO.File]::ReadAllText((Join-Path $target 'scripts/example.ps1')) -eq '# v1' -and
        -not (Test-Path -LiteralPath (Join-Path $target 'scripts/probe/check.py')) -and
        [IO.File]::ReadAllText($skill) -eq 'initial') 'failed installation restores prior content and removes only newly added files'
    $update=& $entry -Apply
    Assert-InstallCase ($update.Action -eq 'Upgrade' -and $update.BackupId -and $update.Changed.Count -eq 3 -and
        [IO.File]::ReadAllText($skill) -eq 'updated' -and
        [IO.File]::ReadAllText((Join-Path $update.BackupPath 'files/SKILL.md')) -eq 'initial') 'verified update retains backup'
    Assert-InstallCase (-not (Test-Path -LiteralPath (Join-Path $update.BackupPath 'files/state')) -and
        -not (Test-Path -LiteralPath (Join-Path $update.BackupPath 'files/config.json'))) 'private data excluded from backup'
    $plan=& $entry -Rollback $update.BackupId -WarningAction SilentlyContinue
    Assert-InstallCase ($plan.Action -eq 'Preview' -and [IO.File]::ReadAllText($skill) -eq 'updated') 'rollback preview makes no change'
    New-TestFile $skill 'edited after installation'
    Assert-InstallStop {& $entry -Rollback $update.BackupId -Apply -WarningAction SilentlyContinue} 'differs' 'rollback refuses to erase local edits'
    New-TestFile $skill 'updated'
    $backupSkill=Join-Path $update.BackupPath 'files/SKILL.md'
    New-TestFile $backupSkill 'changed'
    Assert-InstallStop {& $entry -Rollback $update.BackupId -Apply -WarningAction SilentlyContinue} 'hash mismatch' 'verify rollback files before write'
    New-TestFile $backupSkill 'initial'
    $restore=& $entry -Rollback $update.BackupId -Apply -WarningAction SilentlyContinue
    Assert-InstallCase ($restore.Action -eq 'Rollback' -and $restore.Verified -and $restore.BackupId -and
        [IO.File]::ReadAllText($skill) -eq 'initial' -and -not (Test-Path -LiteralPath (Join-Path $target 'scripts/probe/check.py'))) 'rollback restores the old files and removes only new release files'
    $redo=& $entry -Rollback $restore.BackupId -Apply -WarningAction SilentlyContinue
    Assert-InstallCase ($redo.Verified -and [IO.File]::ReadAllText($skill) -eq 'updated') 'rollback itself is reversible'
    Assert-InstallCase ([IO.File]::ReadAllText($state) -eq 'user-state' -and [IO.File]::ReadAllText($config) -eq 'user-config' -and [IO.File]::ReadAllText($extra) -eq 'unmanaged') 'user state, config and unrelated files preserved'
    Assert-InstallStop {& $entry -Rollback '..\other' -Apply} 'Rollback' 'rollback accepts only generated backup IDs'
    New-TestFile (Join-Path $src 'scripts/example.ps1') 'tampered'
    Assert-InstallStop {& $entry -Apply} 'hash mismatch' 'release hash mismatch fails closed'
    foreach ($key in '../outside.md','scripts/../private.md','config.json','state/manual-confirmations.json','scripts/CON.ps1','assets/firefox/state/history.js') {
        New-TestFile $manifest ('{"version":"bad","files":{"'+$key+'":"'+('a'*64)+'"}}')
        Assert-InstallStop {& $entry -Apply} 'Invalid release file entry' "reject manifest path $key"
    }
    Assert-InstallCase ([IO.File]::ReadAllText($skill) -eq 'updated') 'invalid input cannot change installed version'
} finally {
    $env:CODEX_HOME=$saved
    if (Test-Path -LiteralPath $temp) {
        $actual=(Resolve-Path -LiteralPath $temp).ProviderPath
        if ($actual -ne $temp -or [IO.Path]::GetDirectoryName($actual) -ne $parent -or
            [IO.Path]::GetFileName($actual) -ne $id -or
            ((Get-Item -LiteralPath $actual -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            (Get-ChildItem -LiteralPath $actual -Recurse -Force -Attributes ReparsePoint)) {
            throw 'Unexpected temporary directory contents. Cleanup cancelled.'
        }
        Remove-Item -LiteralPath $actual -Recurse -Force
    }
}
