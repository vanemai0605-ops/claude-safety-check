#Requires -Version 5.1
# Only examine local listening sockets. No connection, DNS request or CIM query.
function Initialize-ClaudeSafeListener {
    if ('ClaudeSafety.ListenerTable' -as [type]) {return}
    Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;

namespace ClaudeSafety {
    public static class ListenerTable {
        const int IPv4=2, IPv6=23, OwnerPidListener=3, InsufficientBuffer=122;
        [DllImport("iphlpapi.dll", ExactSpelling=true),DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        static extern int GetExtendedTcpTable([Out] byte[] table,ref int size,bool sort,int family,int kind,int reserved);

        public sealed class Row {
            public string LocalAddress;
            public int LocalPort;
            public int OwningProcess;
        }

        static void Read(int family,int port,List<Row> result) {
            // Windows MIB_TCPROW_OWNER_PID and MIB_TCP6ROW_OWNER_PID use DWORD
            // alignment and have no pointer fields on either 32 or 64 bit.
            bool v6=family==IPv6;
            int stride=v6 ? 56 : 24;
            int capacity=16384;
            for (int attempt=0; attempt<4; ++attempt) {
                byte[] bytes=new byte[capacity];
                int size=bytes.Length;
                int code=GetExtendedTcpTable(bytes,ref size,false,family,OwnerPidListener,0);
                if (code==InsufficientBuffer && size>capacity && size<=16777216) {
                    capacity=size;
                    continue;
                }
                if (code!=0) throw new Win32Exception(code);
                int count=BitConverter.ToInt32(bytes,0);
                if (size<4 || size>capacity || count<0 || count>(size-4)/stride)
                    throw new InvalidOperationException("Invalid listener table.");
                for (int i=0,offset=4; i<count; ++i,offset+=stride) {
                    // Only the first two bytes of the port DWORD are defined.
                    int at=offset+(v6 ? 20 : 8);
                    if (((bytes[at]<<8)|bytes[at+1])!=port) continue;
                    int state=BitConverter.ToInt32(bytes,offset+(v6 ? 48 : 0));
                    int pid=BitConverter.ToInt32(bytes,offset+stride-4);
                    if (state!=2 || pid<0) throw new InvalidOperationException("Invalid listener row.");
                    byte[] addr=new byte[v6 ? 16 : 4];
                    Buffer.BlockCopy(bytes,offset+(v6 ? 0 : 4),addr,0,addr.Length);
                    IPAddress ip=v6 ? new IPAddress(addr,(uint)IPAddress.NetworkToHostOrder(
                        BitConverter.ToInt32(bytes,offset+16))) : new IPAddress(addr);
                    result.Add(new Row {LocalAddress=ip.ToString(), LocalPort=port, OwningProcess=pid});
                }
                return;
            }
            throw new InvalidOperationException("Listener table changed during query.");
        }

        public static Row[] ForPort(int port) {
            var result=new List<Row>();
            Read(IPv4,port,result);
            Read(IPv6,port,result);
            // Never return a partial table if either family could not be read.
            return result.ToArray();
        }
    }
}
'@
}

function Get-ClaudeSafeListenerRows {
    param([Parameter(Mandatory)][ValidateRange(1,65535)][int]$Port)
    Initialize-ClaudeSafeListener
    [ClaudeSafety.ListenerTable]::ForPort($Port)
}

# The caller verifies DigiLink's path and identity at launch. Bind subsequent
# samples to that process and the exact IPv4 loopback endpoint, not just a PID.
function Test-ClaudeSafeListener {
    param([int]$Port,[int]$OwnerId,[datetime]$StartTimeUtc)
    if ($Port -lt 1 -or $Port -gt 65535 -or $OwnerId -lt 1 -or
        $StartTimeUtc.Kind -ne [DateTimeKind]::Utc) {return 'unknown'}
    try {
        try {$owner=[Diagnostics.Process]::GetProcessById($OwnerId)}
        catch [ArgumentException] {return 'lost'}
        try {
            if ($owner.HasExited -or $owner.StartTime.ToUniversalTime() -ne $StartTimeUtc) {return 'lost'}
            $found=$false
            foreach ($row in @(Get-ClaudeSafeListenerRows -Port $Port)) {
                if ($row.LocalPort -ne $Port) {continue}
                if ($row.LocalAddress -in '0.0.0.0','::','::ffff:0.0.0.0','::ffff:127.0.0.1') {return 'lost'}
                if ($row.LocalAddress -ne '127.0.0.1') {continue}
                if ($found -or $row.OwningProcess -ne $OwnerId) {return 'lost'}
                $found=$true
            }
            if (-not $found -or $owner.HasExited) {return 'lost'}
            return 'ready'
        } finally {$owner.Dispose()}
    } catch {return 'unknown'}
}
