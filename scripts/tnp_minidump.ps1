# ============================================================
# tnp_minidump.ps1 — B-2055 вектор 7: FullMemory-дамп висящего
# процесса (для scripts/tnp_textdiff.py).
# Task Manager даёт MiniDumpWithDataSegs (0x321) — БЕЗ образа
# .text; textdiff требует FullMemory (0x920021).
#
# Запуск (PowerShell от администратора):
#   .\tnp_minidump.ps1 4012 C:\temp\bun_hang.dmp
# затем в песочнице:
#   python3 scripts/tnp_textdiff.py C:\temp\bun_hang.dmp bun-1.4.5-std.exe
# ============================================================
param(
    [Parameter(Mandatory=$true)][int]$TargetPid,
    [Parameter(Mandatory=$true)][string]$OutPath
)

Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class Md {
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern IntPtr OpenProcess(uint acc, bool inh, int pid);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool MiniDumpWriteDump(IntPtr h, int pid, IntPtr file,
        uint type, IntPtr exc, IntPtr usr, IntPtr cb);
    [DllImport("kernel32.dll", SetLastError=true)]
    public static extern bool CloseHandle(IntPtr h);
}
"@

$PROCESS_ALL_ACCESS = 0x1F0FFF
$MiniDumpWithFullMemory = 0x2
$MiniDumpWithHandleData  = 0x1
$MiniDumpWithUnloadedModules = 0x20
$MiniDumpWithFullMemoryInfo = 0x800
$flags = $MiniDumpWithFullMemory -bor $MiniDumpWithHandleData -bor `
         $MiniDumpWithUnloadedModules -bor $MiniDumpWithFullMemoryInfo

$h = [Md]::OpenProcess($PROCESS_ALL_ACCESS, $false, $TargetPid)
if ($h -eq [IntPtr]::Zero) {
    throw "OpenProcess($TargetPid) отказ: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
}
$fs = [System.IO.File]::Create($OutPath)
try {
    $ok = [Md]::MiniDumpWriteDump($h, $TargetPid, $fs.SafeFileHandle.DangerousGetHandle(),
                                  $flags, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero)
    if (-not $ok) {
        throw "MiniDumpWriteDump отказ: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())"
    }
} finally {
    $fs.Close()
    [Md]::CloseHandle($h) | Out-Null
}
Write-Host "дамп: $OutPath ($((Get-Item $OutPath).Length) байт) — FullMemory"
