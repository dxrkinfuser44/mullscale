<#
.SYNOPSIS
  Sample per-process resource usage at a fixed interval into a CSV.

.DESCRIPTION
  Read-only: uses NtQuerySystemInformation(SystemProcessInformation), so no
  process handle is opened and no admin rights are needed. Safe to point at
  the stock mullvad-daemon / tailscaled / tailscale-ipn: it only reads OS
  process counters, never talks to the services.

  CPU: cycle-accurate (per-process CycleTime / calibrated TSC Hz), with the
  tick-quantised user+kernel time recorded alongside as cpu_tick_pct.

.EXAMPLE
  ./monitor.ps1 -Scenario idle -Names burrow-ui,mullvad-daemon -DurationSec 60 -Out idle.csv
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $Scenario,
    [string[]] $Names = @('burrow-ui', 'burrow-service', 'burrow', 'mullvad-daemon', 'tailscaled', 'tailscale-ipn'),
    [long[]] $Pids = @(),
    [double] $DurationSec = 60,
    [int] $IntervalMs = 1000,
    [Parameter(Mandatory)] [string] $Out,
    [string] $StopFile,
    [double] $TscHz = 0
)
$ErrorActionPreference = 'Stop'
# `pwsh -File` passes 'a,b' as one string: split it.
$Names = @($Names | ForEach-Object { $_ -split ',' } | Where-Object { $_ })
. (Join-Path $PSScriptRoot 'load-sampler.ps1')
if ($TscHz -le 0) { $TscHz = Get-BurrowTscHz }
$rows = [BurrowMonitor.Sampler]::Run($Scenario, $Names, $Pids, $DurationSec, $IntervalMs,
    [IO.Path]::GetFullPath($Out), $TscHz, $StopFile)
Write-Host ("{0}: {1} rows -> {2} (TSC {3:N0} MHz)" -f $Scenario, $rows, $Out, ($TscHz / 1e6))
