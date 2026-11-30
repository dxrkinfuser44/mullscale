<#
.SYNOPSIS
  Run the Burrow perf baseline scenarios and write CSVs + summary.

.DESCRIPTION
  Launches release builds of burrow-ui / burrow (CLI) with an isolated
  %APPDATA% (the user's own UI prefs are never read or written), samples them
  plus the stock mullvad-daemon / tailscaled / tailscale-ipn (read-only OS
  counters), and kills every process it launched.

  burrow-service is not exercised: on Windows it only runs under the SCM
  (crates/burrow-service/src/main.rs `run` refuses console mode), and
  installing a service is out of scope.
#>
[CmdletBinding()]
param(
    [string] $Repo = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path,
    [string] $OutDir = (Join-Path $Repo 'docs/perf/data'),
    [double] $ScenarioSec = 60,
    [double] $LeakSec = 600,
    [double] $WarmupSec = 8,
    [string[]] $Only = @()   # e.g. -Only ui-home,cli-status
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'load-sampler.ps1')
Add-Type -Namespace BurrowMonitor -Name Win -MemberDefinition @'
[DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int cmd);
[DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
[DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
'@ -ErrorAction SilentlyContinue

$ui = Join-Path $Repo 'target/release/burrow-ui.exe'
$cli = Join-Path $Repo 'target/release/burrow.exe'
New-Item -ItemType Directory -Force $OutDir | Out-Null
$scratch = Join-Path ([IO.Path]::GetTempPath()) "burrow-monitor-$PID"
$tsc = Get-BurrowTscHz
$daemons = @('mullvad-daemon', 'tailscaled', 'tailscale-ipn')
$notes = [Collections.Generic.List[string]]::new()

function Want($name) { $Only.Count -eq 0 -or $Only -contains $name }

function New-AppData($name, $prefs) {
    $d = Join-Path $scratch $name
    New-Item -ItemType Directory -Force (Join-Path $d 'Burrow') | Out-Null
    if ($prefs) { Set-Content (Join-Path $d 'Burrow/ui.toml') $prefs -Encoding utf8 }
    $d
}

function Get-GpuRunningTime([int] $procId) {
    # GPU Engine "Running Time" is a raw 100 ns counter per engine instance.
    try {
        $s = (Get-Counter "\GPU Engine(pid_${procId}_*)\Running Time" -ErrorAction Stop).CounterSamples
        ($s | Measure-Object -Property RawValue -Sum).Sum
    } catch { $null }
}

function Invoke-UiScenario($name, $appData, [double] $sec, [int] $intervalMs, [string] $mode) {
    $csv = Join-Path $OutDir "$name.csv"; Remove-Item $csv -ErrorAction SilentlyContinue
    $perfLog = Join-Path $OutDir "$name.perf.log"
    $saved = @{ APPDATA = $env:APPDATA; BURROW_UI_PERF = $env:BURROW_UI_PERF }
    $env:APPDATA = $appData; $env:BURROW_UI_PERF = '1'
    try { $p = Start-Process $ui -PassThru -RedirectStandardError $perfLog -RedirectStandardOutput "$perfLog.out" }
    finally { $env:APPDATA = $saved.APPDATA; $env:BURROW_UI_PERF = $saved.BURROW_UI_PERF }
    try {
        $deadline = (Get-Date).AddSeconds(15)
        while ($p.MainWindowHandle -eq 0 -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 200; $p.Refresh() }
        $h = $p.MainWindowHandle
        if ($mode -eq 'minimised') { [void][BurrowMonitor.Win]::ShowWindow($h, 6) }
        else { [void][BurrowMonitor.Win]::ShowWindow($h, 9); [void][BurrowMonitor.Win]::SetForegroundWindow($h) }
        Start-Sleep -Seconds $WarmupSec
        $fgStart = [BurrowMonitor.Win]::GetForegroundWindow() -eq $h
        $gpu0 = Get-GpuRunningTime $p.Id
        $rows = [BurrowMonitor.Sampler]::Run($name, [string[]](@('burrow-ui') + $daemons), [long[]]@(), $sec,
            $intervalMs, $csv, $tsc, $null)
        $gpu1 = Get-GpuRunningTime $p.Id
        $fgEnd = [BurrowMonitor.Win]::GetForegroundWindow() -eq $h
        $gpuPct = if ($null -ne $gpu0 -and $null -ne $gpu1) { '{0:F3}' -f (($gpu1 - $gpu0) / 1e5 / $sec) } else { 'n/a' }
        $notes.Add("$name : pid $($p.Id), $rows rows, foreground at start/end = $fgStart/$fgEnd, GPU engine busy % (sum of engines) = $gpuPct")
    } finally {
        if (-not $p.HasExited) { $p.Kill(); $p.WaitForExit() }
    }
    Write-Host ($notes[-1])
}

$homePrefs = "onboarding_complete = true`ntheme = `"dark`"`nreduced_motion = false`n"
$homeReduced = "onboarding_complete = true`ntheme = `"dark`"`nreduced_motion = true`n"

if (Want 'ui-home') { Invoke-UiScenario 'ui-home' (New-AppData home $homePrefs) $ScenarioSec 1000 'foreground' }
if (Want 'ui-home-reduced-motion') { Invoke-UiScenario 'ui-home-reduced-motion' (New-AppData reduced $homeReduced) $ScenarioSec 1000 'foreground' }
if (Want 'ui-minimised') { Invoke-UiScenario 'ui-minimised' (New-AppData min $homePrefs) $ScenarioSec 1000 'minimised' }
if (Want 'ui-onboarding') { Invoke-UiScenario 'ui-onboarding' (New-AppData onboarding $null) $ScenarioSec 1000 'foreground' }

if (Want 'cli-status') {
    $runs = foreach ($i in 1..20) { , [BurrowMonitor.Sampler]::RunOnce($cli, 'status') }
    $csv = Join-Path $OutDir 'cli-status.csv'
    'run,wall_ms,cpu_ms_cycles,cpu_ms_tick,peak_ws_mib,peak_private_mib,exit_code' | Set-Content $csv
    $i = 0
    foreach ($r in $runs) {
        $i++
        '{0},{1:F2},{2:F3},{3:F1},{4:F2},{5:F2},{6}' -f $i, $r[0], ($r[1] / $tsc * 1000), $r[2], ($r[3] / 1MB), ($r[4] / 1MB), $r[5] |
            Add-Content $csv
    }
    $notes.Add("cli-status : 20 one-shot runs -> $csv (exit code $($runs[0][5]) = no burrow-service)")
    Write-Host ($notes[-1])
}

if (Want 'ui-home-leak') {
    Invoke-UiScenario 'ui-home-leak' (New-AppData leak $homePrefs) $LeakSec 5000 'foreground'
}

Set-Content (Join-Path $OutDir 'run-notes.txt') ($notes + "TSC Hz used: $tsc") -Encoding utf8
Remove-Item -Recurse -Force $scratch -ErrorAction SilentlyContinue
