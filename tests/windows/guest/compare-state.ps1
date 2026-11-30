<#
.SYNOPSIS
  GUEST ONLY. Diff two snapshot-state.ps1 files; exit 1 on any change to stock-owned objects.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$VMName,
    [Parameter(Mandatory)][string]$Before,
    [Parameter(Mandatory)][string]$After,
    [string]$ReportFile
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\lib\BurrowVmGuard.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '..\lib\StateDiff.psm1') -Force
[void](Assert-GuestSide -VMName $VMName)

$diff = @(Compare-Snapshot -Before (Read-SnapshotFile -Path $Before) -After (Read-SnapshotFile -Path $After))
$report = Format-DiffReport -Diff $diff
$stock = @($diff | Where-Object { $_.Class -eq 'stock' })
$summary = if ($stock.Count -eq 0) { "PASS: no stock-owned changes ($($diff.Count) info diffs)" } else { "FAIL: $($stock.Count) stock-owned changes" }
$out = @($summary) + @($report)
if ($ReportFile) { $out | Set-Content -LiteralPath $ReportFile -Encoding UTF8 }
$out | ForEach-Object { Write-Output $_ }
if ($stock.Count -gt 0) { exit 1 } else { exit 0 }
