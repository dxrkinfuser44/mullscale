<#
.SYNOPSIS
  Per-thread context switches/s (wakeups) of one process, with thread names.
.EXAMPLE
  ./threads.ps1 -ProcessId (Get-Process burrow-ui).Id -Ms 10000
#>
param([Parameter(Mandatory)] [long] $ProcessId, [int] $Ms = 10000)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'load-sampler.ps1')
"tid`tcswitch_per_s`tname"
[BurrowMonitor.Sampler]::ThreadReport($ProcessId, $Ms)
