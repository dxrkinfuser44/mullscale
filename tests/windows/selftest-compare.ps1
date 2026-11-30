<#
.SYNOPSIS
  Pester-free self-test of the snapshot diff logic. Pure file comparison: it loads only
  lib/StateDiff.psm1 (no system access) and the JSON fixtures. Safe on any machine; it does
  not call the guarded guest scripts.
#>
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'lib\StateDiff.psm1') -Force
$fx = Join-Path $PSScriptRoot 'fixtures'
$before = Read-SnapshotFile -Path (Join-Path $fx 'before.json')
$clean = Read-SnapshotFile -Path (Join-Path $fx 'after-clean.json')
$dirty = Read-SnapshotFile -Path (Join-Path $fx 'after-dirty.json')

$failures = 0
function Check([string]$Name, [bool]$Cond) {
    if ($Cond) { Write-Output "ok   $Name" } else { Write-Output "FAIL $Name"; $script:failures++ }
}
function Has($Diff, [string]$Path, [string]$Kind) {
    @($Diff | Where-Object { $_.Path -eq $Path -and $_.Kind -eq $Kind -and $_.Class -eq 'stock' }).Count -eq 1
}

# 1. identical
$d0 = @(Compare-Snapshot -Before $before -After $before)
Check 'identical snapshots: no diffs' ($d0.Count -eq 0)

# 2. clean run: reordered keys/arrays, Burrow objects appear -> info only
$d1 = @(Compare-Snapshot -Before $before -After $clean)
Check 'clean: zero stock diffs' (@($d1 | Where-Object Class -eq 'stock').Count -eq 0)
Check 'clean: meta ignored' (@($d1 | Where-Object { $_.Path -like 'meta.*' }).Count -eq 0)
Check 'clean: Burrow WFP filterCount is info' (@($d1 | Where-Object { $_.Path -eq 'wfp.other.{22222222-0000-0000-0000-000000000002}.filterCount' -and $_.Class -eq 'info' }).Count -eq 1)
Check 'clean: Burrow adapter added is info' (@($d1 | Where-Object { $_.Path -eq 'adapters.Burrow.status' -and $_.Kind -eq 'added' -and $_.Class -eq 'info' }).Count -eq 1)
Check 'clean: routes change is info' (@($d1 | Where-Object { $_.Path -eq 'routes' -and $_.Class -eq 'info' }).Count -eq 1)

# 3. dirty run: every kind of stock damage is caught
$d2 = @(Compare-Snapshot -Before $before -After $dirty)
Check 'dirty: split-tunnel driver re-pointed' (Has $d2 'services.mullvad-split-tunnel.reg_ImagePath' 'changed')
Check 'dirty: NRPTRuleIDs changed' (Has $d2 'nrpt.ruleIds' 'changed')
Check 'dirty: NRPT rule removed' (Has $d2 'nrpt.rules.{b2}.GenericDNSServers' 'removed')
Check 'dirty: Tailscale-In address changed' (Has $d2 'firewall.Tailscale-In.remoteAddress' 'changed')
Check 'dirty: stock WFP filter removed' (Has $d2 'wfp.stock.{11111111-0000-0000-0000-000000000001}.filters.{f0000001}.action' 'removed')
Check 'dirty: filter added to stock provider' (Has $d2 'wfp.stock.{11111111-0000-0000-0000-000000000001}.filters.{f0000099}.name' 'added')
Check 'dirty: untouched Tailscale-Process not reported' (@($d2 | Where-Object { $_.Path -like 'firewall.Tailscale-Process*' }).Count -eq 0)
Check 'dirty: report marks FAIL lines' (@(Format-DiffReport -Diff $d2 | Where-Object { $_ -like 'FAIL *' }).Count -eq @($d2 | Where-Object Class -eq 'stock').Count)

# 4. classification
Check 'class services' ((Get-PathClass -Path 'services.X.pathName') -eq 'stock')
Check 'class adapters' ((Get-PathClass -Path 'adapters.X') -eq 'info')
Check 'class wfp.other' ((Get-PathClass -Path 'wfp.other.k.filterCount') -eq 'info')

if ($failures -gt 0) { Write-Output "selftest: $failures failed"; exit 1 }
Write-Output 'selftest: all passed'
exit 0
