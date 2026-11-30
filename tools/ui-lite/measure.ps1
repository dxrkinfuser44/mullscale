# Idle-cost measurement for a desktop UI process (Windows).
#
#   pwsh tools/ui-lite/measure.ps1 -Exe target/release/burrow-lite.exe `
#        -State visible -Env "BURROW_LITE_TAB=status"
#
# CPU comes from QueryProcessCycleTime (cycles / nominal clock / wall time),
# not TotalProcessorTime: Windows charges process time in 15.625 ms ticks,
# which is meaningless at low wake-up rates (docs/design/ui/perf.md).
# Wake-ups = context switches of the process's threads over the sample
# (raw cumulative thread counters, Win32_PerfRawData_PerfProc_Thread).
#
# -State visible   : window open, not touched
#        minimized : window minimised (ShowWindow SW_MINIMIZE)
#        closed    : WM_CLOSE sent to the window (tray apps keep running)
param(
    [Parameter(Mandatory)] [string] $Exe,
    [string] $Env = '',
    [ValidateSet('visible', 'minimized', 'closed')] [string] $State = 'visible',
    [double] $SettleSeconds = 6,
    [int] $SampleSeconds = 10,
    [string] $Label = ''
)
$ErrorActionPreference = 'Stop'
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class Meas {
    [DllImport("kernel32.dll")] public static extern bool QueryProcessCycleTime(IntPtr h, out ulong cycles);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int cmd);
    [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint msg, IntPtr w, IntPtr l);
}
"@
$mhz = (Get-CimInstance Win32_Processor | Select-Object -First 1).MaxClockSpeed

$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = (Resolve-Path $Exe).Path
$psi.UseShellExecute = $false
foreach ($kv in ($Env -split ';' | Where-Object { $_ })) {
    $k, $v = $kv -split '=', 2
    $psi.Environment[$k] = $v
}
$p = [System.Diagnostics.Process]::Start($psi)
try {
    $deadline = (Get-Date).AddSeconds(20)
    while ($p.MainWindowHandle -eq [IntPtr]::Zero -and (Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 100; $p.Refresh()
    }
    $h = $p.MainWindowHandle
    Start-Sleep -Milliseconds ([int]($SettleSeconds * 1000))
    switch ($State) {
        'minimized' { [void][Meas]::ShowWindow($h, 6); Start-Sleep -Seconds 3 }
        'closed' { [void][Meas]::PostMessage($h, 0x10, [IntPtr]::Zero, [IntPtr]::Zero); Start-Sleep -Seconds 3 }
    }
    if ($p.HasExited) { throw "process exited (no tray host?)" }

    $ctx = {
        (Get-CimInstance Win32_PerfRawData_PerfProc_Thread -Filter "IDProcess = $($p.Id)" |
            Measure-Object ContextSwitchesPersec -Sum).Sum
    }
    $s0 = & $ctx
    $c0 = [uint64]0; [void][Meas]::QueryProcessCycleTime($p.Handle, [ref]$c0)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    Start-Sleep -Seconds $SampleSeconds
    $c1 = [uint64]0; [void][Meas]::QueryProcessCycleTime($p.Handle, [ref]$c1)
    $secs = $sw.Elapsed.TotalSeconds
    $s1 = & $ctx
    $cpu = 100.0 * ($c1 - $c0) / ($mhz * 1e6) / $secs
    # Threads that exit during the sample drop out of the sum; clamp at 0.
    $cs = [Math]::Max(0, ($s1 - $s0)) / $secs
    $p.Refresh()
    [pscustomobject]@{
        Label        = $Label
        State        = $State
        CpuPctOfCore = [Math]::Round($cpu, 2)
        CtxSwitchPerS = [Math]::Round($cs, 1)
        WorkingSetMB = [Math]::Round($p.WorkingSet64 / 1MB, 1)
        PrivateMB    = [Math]::Round($p.PrivateMemorySize64 / 1MB, 1)
        PeakWSMB     = [Math]::Round($p.PeakWorkingSet64 / 1MB, 1)
        Threads      = $p.Threads.Count
        Seconds      = [Math]::Round($secs, 1)
    }
} finally {
    if (-not $p.HasExited) { $p.Kill() }
}
