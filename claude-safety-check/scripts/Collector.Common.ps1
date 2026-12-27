# Pure helpers for the offline collector. Do not put raw addresses, proxy text or
# user-controlled strings into the report, even when the value looks like a URL.
function Get-ClaudeContextHash([object[]]$Parts) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try {
        $joined=(@($Parts | ForEach-Object { "$(([string]$_).Length)#$_" }) -join '|')
        return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($joined)))).Replace('-','').ToLowerInvariant()
    } finally { $sha.Dispose() }
}

# Same uppercase SHA-256 as Get-FileHash. Windows PowerShell may inherit a
# module search path from PowerShell 7 without the 5.1 Utility module.
function Get-ClaudeFileDigest([string]$Path) {
    $stream=[IO.File]::Open($Path,'Open','Read','Read')
    try {
        $sha=[Security.Cryptography.SHA256]::Create()
        try {return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-','')}
        finally {$sha.Dispose()}
    } finally {$stream.Dispose()}
}

function Get-ClaudeFileStamp([string]$Path) {
    if(-not $Path){return ''}
    try{
        $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if($item.PSIsContainer){return ''}
        return Get-ClaudeContextHash @($item.FullName,$item.Length,$item.LastWriteTimeUtc.Ticks,$item.VersionInfo.FileVersion)
    }catch{return ''}
}

function Get-ClaudeProfileInventory([string]$Path) {
    if(-not (Test-Path -LiteralPath $Path -PathType Leaf)){return}
    $inside=$false; $current=$null
    foreach($line in [IO.File]::ReadLines($Path)){
        if($line -match '^\s*\['){
            if($inside){[pscustomobject]$current}
            $inside=$line -match '^\s*\[Profile[0-9]+\]\s*$'
            $current=@{}
        } elseif($inside -and $line -match '^(Path|Name|IsRelative|Default)=(.*)$'){
            $current[$Matches[1]]=$Matches[2]
        }
    }
    if($inside){[pscustomobject]$current}
}

function Get-ClaudeProxyInventory($Settings,[string]$WinHttp,[hashtable]$Variables) {
    $evidence=@()
    if($null -ne $Settings){
        $enabled=if([string]$Settings.ProxyEnable -eq '1'){'on'}else{'off/unknown'}
        $evidence+="Windows=$enabled; server=$([bool]$Settings.ProxyServer); PAC=$([bool]$Settings.AutoConfigURL)"
    }
    if($WinHttp){$evidence+='WinHTTP 配置已读取，原文已隐藏'}
    $envNames=@('HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY') | Where-Object {$Variables[$_]}
    if($envNames){$evidence+="已设置的变量 $($envNames -join ', ')"}
    return $evidence
}

function Get-ClaudePermissions([string[]]$Files) {
    $summary=[ordered]@{allow=0;ask=0;deny=0;unreadable=0;present=0}
    foreach($file in @($Files|Sort-Object -Unique)){
        try {
            if(-not (Test-Path -LiteralPath $file -PathType Leaf -ErrorAction Stop)){continue}
            $summary.present++
            if((Get-Item -LiteralPath $file -ErrorAction Stop).Length -gt 2MB){throw 'Settings too large'}
            $text=[IO.File]::ReadAllText($file)
            # PS 7 can unwrap a one-object JSON array while PS 5.1 can wrap
            # non-objects as PSObject. Check both the input shape and CLR type.
            if(-not $text.TrimStart().StartsWith('{')){throw 'Invalid root'}
            $setting=ConvertFrom-Json -InputObject $text -ErrorAction Stop
            if($null -eq $setting -or $setting.GetType().FullName -ne 'System.Management.Automation.PSCustomObject'){throw 'Invalid root'}
            if(-not $setting.PSObject.Properties['permissions']){continue}
            if($null -eq $setting.permissions -or $setting.permissions.GetType().FullName -ne 'System.Management.Automation.PSCustomObject'){throw 'Invalid permissions'}
            $staged=@{allow=0;ask=0;deny=0}
            foreach($key in 'allow','ask','deny'){
                $property=$setting.permissions.PSObject.Properties[$key]
                if(-not $property){continue}
                if($property.Value -isnot [array]){throw 'Invalid permission list'}
                foreach($v in $property.Value){
                    if($v -isnot [string] -or -not $v.Trim()){throw 'Invalid permission item'}
                    $staged[$key]++
                }
            }
            foreach($key in 'allow','ask','deny'){$summary[$key]+=$staged[$key]}
        }catch{$summary.unreadable++}
    }
    return [pscustomobject]$summary
}

# Only count recognized tools in dated assistant tool_use blocks. No output of
# commands, tool arguments, file names, prompt text or full log records.
function Get-ClaudeActivity([string]$ProjectsRoot,[int]$Days){
    $counts=@{}; $partial=$false; $present=$false
    $cutoff=[DateTimeOffset]::UtcNow.AddDays(-$Days)
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $total=0
    try{
        if(Test-Path -LiteralPath $ProjectsRoot -PathType Container -ErrorAction Stop){
            $files=@(Get-ChildItem -LiteralPath $ProjectsRoot -Filter '*.jsonl' -File -Recurse -ErrorAction Stop | Select-Object -First 501)
            $present=($files.Count -gt 0)
            if($files.Count -gt 500){$partial=$true}
            $recent=@($files|Where-Object {$_.LastWriteTimeUtc -ge $cutoff.UtcDateTime} | Sort-Object LastWriteTimeUtc -Descending)
            if($recent.Count -gt 200){$partial=$true}
            foreach($f in ($recent|Select-Object -First 200)){
                if($clock.Elapsed.TotalSeconds -gt 3 -or $total -gt 16MB){$partial=$true;break}
                if($f.Length -gt 16MB -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)){$partial=$true;continue}
                $total+=$f.Length
                foreach($line in [IO.File]::ReadLines($f.FullName)){
                    if($clock.Elapsed.TotalSeconds -gt 3){$partial=$true;break}
                    if($line -notmatch '"tool_use"'){continue}
                    if($line.Length -gt 524288){$partial=$true;continue}
                    try{
                        $row=ConvertFrom-Json -InputObject $line -ErrorAction Stop
                        if($row.type -ne 'assistant' -or $row.message.role -ne 'assistant'){continue}
                        if(-not $row.timestamp){$partial=$true;continue}
                        $stamp=[DateTimeOffset]$row.timestamp
                        if($stamp -lt $cutoff -or $stamp -gt [DateTimeOffset]::UtcNow){continue}
                        foreach($block in $row.message.content){
                            if($block.type -ne 'tool_use'){continue}
                            $k=if($block.name -cin @('Bash','Read','Write','Edit','Glob','Grep','WebFetch','WebSearch','NotebookEdit','Task')){$block.name}else{'Other'}
                            $counts[$k]=1+[int]$counts[$k]
                        }
                    }catch{$partial=$true}
                }
            }
        }
    }catch{$partial=$true}
    return [pscustomobject]@{Present=$present;Partial=$partial;Counts=$counts}
}

function Get-ClaudeFirefoxConnections([object[]]$Rows,[object[]]$Processes,[int]$Port,[bool]$Reliable) {
    $targets=@($Processes | Where-Object {$_.ProcessName -eq 'firefox'} | ForEach-Object {$_.Id})
    $remote=0; $viaProxy=0
    foreach($row in $Rows){
        if($row.State -ne 'Established' -or $row.OwningProcess -notin $targets){continue}
        $ip=$null
        if(-not [ipaddress]::TryParse([string]$row.RemoteAddress,[ref]$ip)){$Reliable=$false;continue}
        if($ip.IsIPv4MappedToIPv6){$ip=$ip.MapToIPv4()}
        if(-not [ipaddress]::IsLoopback($ip)){$remote++}
        elseif($ip.ToString() -eq '127.0.0.1' -and $row.RemotePort -eq $Port){$viaProxy++}
    }
    $status=if($remote){'review'}elseif(-not $Reliable){'unknown'}else{'info'}
    [pscustomobject]@{Status=$status;Remote=$remote;ToProxy=$viaProxy;Processes=$targets.Count}
}

function Get-ClaudeNetworkKey([string]$ProfileId,[string[]]$Parts,[bool]$Complete) {
    if(-not $Complete -or -not $ProfileId -or -not $Parts.Count){return ''}
    return Get-ClaudeContextHash (@('network-v3',$ProfileId)+$Parts)
}
