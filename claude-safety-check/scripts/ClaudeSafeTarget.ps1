#Requires -Version 5.1
# Bind one dedicated Firefox main process. Never log command lines, owner IDs or paths.
if (-not (Test-Path Function:\Get-ClaudeFirefoxSession)) {. (Join-Path $PSScriptRoot 'FirefoxGuard.ps1')}
if (-not (Test-Path Function:\Initialize-ClaudeLinkNative)) {. (Join-Path $PSScriptRoot 'LinkAudit.ps1')}

function Initialize-ClaudeSafeWindows {
    if ('ClaudeSafety.DedicatedWindows' -as [type]) {return}
    # Keep a query-only process handle while checking each window. Never target
    # a window by title, acknowledge a prompt, or terminate a process.
    Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
namespace ClaudeSafety {
    public static class DedicatedWindows {
        delegate bool Visitor(IntPtr window, IntPtr data);
        [DllImport("kernel32.dll", ExactSpelling=true)]
        static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
        [DllImport("kernel32.dll", ExactSpelling=true)]
        static extern bool CloseHandle(IntPtr handle);
        [DllImport("kernel32.dll", ExactSpelling=true)]
        static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
        [DllImport("kernel32.dll", ExactSpelling=true)]
        static extern bool GetProcessTimes(IntPtr process, out long creation, out long exit, out long kernel, out long user);
        [DllImport("user32.dll", ExactSpelling=true)]
        static extern bool EnumWindows(Visitor callback, IntPtr data);
        [DllImport("user32.dll", ExactSpelling=true)]
        static extern uint GetWindowThreadProcessId(IntPtr window, out uint pid);
        [DllImport("user32.dll", ExactSpelling=true)]
        static extern bool IsWindowVisible(IntPtr window);
        [DllImport("user32.dll", ExactSpelling=true)]
        static extern bool IsWindowEnabled(IntPtr window);
        [DllImport("user32.dll", ExactSpelling=true)]
        static extern IntPtr GetWindow(IntPtr window, uint kind);
        [DllImport("user32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
        static extern int GetClassNameW(IntPtr window, StringBuilder name, int capacity);
        [DllImport("user32.dll", ExactSpelling=true)]
        static extern bool PostMessageW(IntPtr window, uint message, IntPtr wParam, IntPtr lParam);

        static bool IsBrowserWindow(IntPtr window, uint processId) {
            uint owner;
            if (GetWindowThreadProcessId(window, out owner)==0 || owner!=processId ||
                !IsWindowVisible(window) || GetWindow(window,4)!=IntPtr.Zero) return false; // GW_OWNER
            var name=new StringBuilder(128);
            return GetClassNameW(window,name,name.Capacity)>0 && name.ToString()=="MozillaWindowClass";
        }
        public static string RequestClose(uint processId, long creationTime) {
            // SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION
            IntPtr handle=OpenProcess(0x101000,false,processId);
            if (handle==IntPtr.Zero) return "blocked";
            try {
                long start,exit,kernel,user;
                if (!GetProcessTimes(handle,out start,out exit,out kernel,out user) || start!=creationTime)
                    return "blocked";
                var windows=new List<IntPtr>();
                if (!EnumWindows(delegate(IntPtr w, IntPtr unused) {
                    if (IsBrowserWindow(w,processId)) windows.Add(w);
                    return true;
                },IntPtr.Zero)) return "blocked";
                // A new browser can own parent.lock before its first window
                // exists. Only this outcome is safe to retry: nothing was sent.
                if (windows.Count==0 && WaitForSingleObject(handle,0)==258) return "pending";
                if (windows.Count==0) return "blocked";
                bool all=true;
                foreach (IntPtr w in windows) {
                    uint owner;
                    if (!IsBrowserWindow(w,processId) || !IsWindowEnabled(w) ||
                        WaitForSingleObject(handle,0)!=258 || // WAIT_TIMEOUT: still alive
                        GetWindowThreadProcessId(w,out owner)==0 || owner!=processId ||
                        !PostMessageW(w,0x0010,IntPtr.Zero,IntPtr.Zero)) all=false; // WM_CLOSE
                }
                return all ? "requested" : "blocked";
            } finally { CloseHandle(handle); }
        }
    }
}
'@
}

function Get-ClaudeSafeProcessStamp([int]$ProcessId) {
    $process=[Diagnostics.Process]::GetProcessById($ProcessId)
    try {
        if ($process.ProcessName -ne 'firefox' -or $process.HasExited) {return $null}
        [pscustomobject]@{StartTimeUtc=$process.StartTime.ToUniversalTime(); SessionId=$process.SessionId}
    } finally {$process.Dispose()}
}

function Test-ClaudeSafeTargetAlive($Target) {
    if ($Target.ProcessId -isnot [int] -or $Target.ProcessId -lt 1 -or $Target.StartTimeUtc -isnot [datetime]) {return $false}
    try {
        $stamp=Get-ClaudeSafeProcessStamp $Target.ProcessId
        return ($stamp -and $stamp.SessionId -eq $Target.SessionId -and $stamp.StartTimeUtc -eq $Target.StartTimeUtc)
    } catch {return $false}
}

function Get-ClaudeSafeTarget {
    param([string]$FirefoxPath,[string]$ProfilePath,[datetime]$NotBeforeUtc=[datetime]::MinValue)
    try {
        $binary=Resolve-ClaudeLocalPath $FirefoxPath
        $profileDir=Resolve-ClaudeLocalPath $ProfilePath
        if ((Get-ClaudeFirefoxSession $profileDir) -ne 'locked' -or
            -not (Test-ClaudeFirefoxProfilePath $profileDir) -or -not (Test-ClaudeFirefoxBinary $binary)) {return $null}
        $session=[Diagnostics.Process]::GetCurrentProcess().SessionId
        $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        if ($session -le 0 -or -not $sid) {return $null}
        $rows=@(Get-CimInstance -ClassName Win32_Process -Filter "Name='firefox.exe' AND SessionId=$session" `
            -Property Name,ProcessId,ExecutablePath,CommandLine,SessionId,CreationDate -ErrorAction Stop)
        Initialize-ClaudeLinkNative
        $match=$null
        $urls=@((Get-ClaudePreflightUrl),'https://ip.net.coffee/claude','https://claude.ai/','https://claude.ai','https://claude.ai/login')
        foreach ($row in $rows) {
            if ($row.SessionId -ne $session -or $row.Name -ne 'firefox.exe' -or -not $row.CommandLine) {return $null}
            $argv=[ClaudeSafety.LinkShell]::Arguments($row.CommandLine)
            if ($argv -contains '-contentproc' -or $argv -contains '--contentproc' -or $argv -contains '--backgroundtask') {continue}
            if ($argv -notcontains $profileDir) {continue}
            if ($null -ne $match -or $argv.Length -ne 5 -or $argv[1] -cne '--no-remote' -or $argv[2] -cne '--profile' -or
                ![string]::Equals($profileDir,$argv[3],[StringComparison]::OrdinalIgnoreCase) -or
                ![string]::Equals($binary,$argv[0],[StringComparison]::OrdinalIgnoreCase) -or
                ![string]::Equals($binary,$row.ExecutablePath,[StringComparison]::OrdinalIgnoreCase) -or
                $argv[4] -cnotin $urls) {return $null}
            $match=$row
        }
        if ($null -eq $match -or $match.ProcessId -lt 1 -or $match.CreationDate -isnot [datetime]) {return $null}
        $owner=Invoke-CimMethod -InputObject $match -MethodName GetOwnerSid -ErrorAction Stop
        if ($null -eq $owner.ReturnValue -or $owner.ReturnValue -ne 0 -or $sid -cne $owner.Sid) {return $null}
        $stamp=Get-ClaudeSafeProcessStamp $match.ProcessId
        # CIM clock precision is lower than the native creation time. Bind and
        # subsequently recheck the full native timestamp, never a rounded time.
        if (-not $stamp -or $stamp.SessionId -ne $session -or $stamp.StartTimeUtc -lt $NotBeforeUtc -or
            [math]::Abs(($stamp.StartTimeUtc-$match.CreationDate.ToUniversalTime()).Ticks) -ge 10000) {return $null}
        Initialize-ClaudeSafeWindows
        return [pscustomobject]@{
            ProcessId=[int]$match.ProcessId; StartTimeUtc=$stamp.StartTimeUtc; SessionId=$session
            OwnerSid=$sid; FirefoxPath=$binary; ProfilePath=$profileDir
        }
    } catch {return $null}
}

function Send-ClaudeSafeWindowRequest($Target) {
    return [ClaudeSafety.DedicatedWindows]::RequestClose($Target.ProcessId,$Target.StartTimeUtc.ToFileTimeUtc())
}

function Request-ClaudeSafeClose($Target) {
    if (-not $Target -or -not $Target.OwnerSid -or -not $Target.ProfilePath -or -not $Target.FirefoxPath) {return 'unverified'}
    try {
        if (-not (Test-ClaudeSafeTargetAlive $Target)) {return 'gone'}
        $live=Get-ClaudeSafeTarget -FirefoxPath $Target.FirefoxPath -ProfilePath $Target.ProfilePath
        if (-not $live -or $live.ProcessId -ne $Target.ProcessId -or $live.StartTimeUtc -ne $Target.StartTimeUtc -or
            $live.SessionId -ne $Target.SessionId -or $live.OwnerSid -cne $Target.OwnerSid) {return 'unverified'}
        $result=Send-ClaudeSafeWindowRequest $live
        if ($result -is [string] -and $result -cin 'requested','pending') {return $result}
        return 'blocked'
    } catch {return 'unverified'}
}
