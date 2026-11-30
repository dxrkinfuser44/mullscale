# Launch an app, capture its client area to a PNG, close it.
#
#   pwsh tools/ui-lite/capture.ps1 -Exe target/debug/burrow-lite.exe -Out shot.png `
#        -Env "BURROW_LITE_MOCK=protected;BURROW_LITE_TAB=status"
#
# -OneX scales the capture to 1x (logical px) when the display runs above
# 100 %: GPUI renders at the monitor DPI, so a 1x image is the device capture
# resampled by 1/scale (high-quality bicubic).
param(
    [Parameter(Mandatory)] [string] $Exe,
    [Parameter(Mandatory)] [string] $Out,
    [string] $Env = '',
    [double] $SettleSeconds = 2.0,
    [switch] $OneX
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class Cap {
    [StructLayout(LayoutKind.Sequential)] public struct RECT { public int L, T, R, B; }
    [StructLayout(LayoutKind.Sequential)] public struct POINT { public int X, Y; }
    [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool ClientToScreen(IntPtr h, ref POINT p);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern uint GetDpiForWindow(IntPtr h);
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr hdc, uint flags);
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
    [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
}
"@
[void][Cap]::SetProcessDPIAware()
# Park the pointer so no row is captured in its hover state.
[void][Cap]::SetCursorPos(0, 0)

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
    if ($p.MainWindowHandle -eq [IntPtr]::Zero) { throw "no window" }
    $h = $p.MainWindowHandle
    [void][Cap]::SetForegroundWindow($h)
    Start-Sleep -Milliseconds ([int]($SettleSeconds * 1000))
    $r = New-Object Cap+RECT; [void][Cap]::GetClientRect($h, [ref]$r)
    $pt = New-Object Cap+POINT; [void][Cap]::ClientToScreen($h, [ref]$pt)
    $w = $r.R - $r.L; $hgt = $r.B - $r.T
    # PrintWindow(PW_RENDERFULLCONTENT) works for DirectX windows even when
    # the window is not in the foreground; crop the frame to the client area.
    $wr = New-Object Cap+RECT; [void][Cap]::GetWindowRect($h, [ref]$wr)
    $full = New-Object System.Drawing.Bitmap ($wr.R - $wr.L), ($wr.B - $wr.T)
    $g = [System.Drawing.Graphics]::FromImage($full)
    $hdc = $g.GetHdc()
    [void][Cap]::PrintWindow($h, $hdc, 2)
    $g.ReleaseHdc($hdc); $g.Dispose()
    $crop = New-Object System.Drawing.Rectangle ($pt.X - $wr.L), ($pt.Y - $wr.T), $w, $hgt
    $bmp = $full.Clone($crop, $full.PixelFormat)
    $full.Dispose()
    $scale = [Cap]::GetDpiForWindow($h) / 96.0
    if ($OneX -and $scale -gt 1.0) {
        $w1 = [int][Math]::Round($w / $scale); $h1 = [int][Math]::Round($hgt / $scale)
        $small = New-Object System.Drawing.Bitmap $w1, $h1
        $g2 = [System.Drawing.Graphics]::FromImage($small)
        $g2.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
        $g2.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
        $g2.DrawImage($bmp, 0, 0, $w1, $h1)
        $g2.Dispose(); $bmp.Dispose(); $bmp = $small
    }
    $dir = Split-Path -Parent $Out
    if ($dir) { New-Item -ItemType Directory -Force $dir | Out-Null }
    $bmp.Save($Out, [System.Drawing.Imaging.ImageFormat]::Png)
    "captured $Out ($($bmp.Width)x$($bmp.Height), dpi scale $scale)"
    $bmp.Dispose()
} finally {
    if (-not $p.HasExited) { $p.Kill() }
}
