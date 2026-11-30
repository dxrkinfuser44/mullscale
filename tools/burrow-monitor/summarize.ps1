<#
.SYNOPSIS
  Summarise monitor.ps1 CSVs: per scenario x process, mean / p95 / max, plus
  working-set and handle slopes (least squares, per 10 min).
.EXAMPLE
  ./summarize.ps1 -Csv docs/perf/data/*.csv -OutMd summary.md
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string[]] $Csv,
    [string] $OutMd,
    [double] $SkipSec = 0   # drop the first N seconds (warm-up) before stats
)
$ErrorActionPreference = 'Stop'
# `pwsh -File` passes 'a,b' as one string: split it.
$Csv = @($Csv | ForEach-Object { $_ -split ',' } | Where-Object { $_ })
$inv = [Globalization.CultureInfo]::InvariantCulture

function Stat([double[]] $v) {
    if ($v.Count -eq 0) { return @{ mean = 0; p95 = 0; max = 0 } }
    $s = $v | Sort-Object
    $i = [math]::Min($s.Count - 1, [math]::Ceiling(0.95 * $s.Count) - 1)
    @{ mean = ($v | Measure-Object -Average).Average; p95 = $s[$i]; max = $s[-1] }
}
function Slope([double[]] $x, [double[]] $y) {
    $n = $x.Count; if ($n -lt 3) { return 0 }
    $mx = ($x | Measure-Object -Average).Average; $my = ($y | Measure-Object -Average).Average
    $num = 0; $den = 0
    for ($i = 0; $i -lt $n; $i++) { $num += ($x[$i] - $mx) * ($y[$i] - $my); $den += ($x[$i] - $mx) * ($x[$i] - $mx) }
    if ($den -eq 0) { 0 } else { $num / $den * 600 }   # per 10 min
}
function F($v, $d = 2) { ([double]$v).ToString("F$d", $inv) }
function Col($rows, $name) { [double[]]@($rows | ForEach-Object { [double]::Parse($_.$name, $inv) }) }

$rows = foreach ($f in ($Csv | ForEach-Object { Get-ChildItem $_ })) { Import-Csv $f }
$rows = $rows | Where-Object { [double]::Parse($_.elapsed_s, $inv) -ge $SkipSec }

$out = [Text.StringBuilder]::new()
[void]$out.AppendLine('| scenario | process | n | CPU % mean | CPU % p95 | CPU % max | tick-CPU % mean | cswitch/s mean | cswitch/s p95 | WS MiB mean | WS MiB max | private MiB max | handles mean | handles max | threads max | I/O ops/s mean | I/O KiB/s mean | WS slope MiB/10min | handle slope /10min |')
[void]$out.AppendLine('|---|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|')
foreach ($g in ($rows | Group-Object scenario, proc, pid)) {
    $r = $g.Group
    $cpu = Stat (Col $r cpu_pct); $cs = Stat ([double[]]@(Col $r cswitch_per_s | Where-Object { $_ -lt 1e9 })); $ws = Stat (Col $r ws_mib)  # cswitch < 1e9: drops pre-fix underflow rows
    $pv = Stat (Col $r private_mib); $h = Stat (Col $r handles); $th = Stat (Col $r threads)
    $tick = Stat (Col $r cpu_tick_pct)
    $ops = Stat ((Col $r read_ops_s), (Col $r write_ops_s), (Col $r other_ops_s) | ForEach-Object -Begin { $acc = $null } -Process {
            if ($null -eq $acc) { $acc = [double[]]$_.Clone() } else { for ($i = 0; $i -lt $acc.Count; $i++) { $acc[$i] += $_[$i] } } } -End { , $acc })
    $kib = Stat ((Col $r read_kib_s), (Col $r write_kib_s), (Col $r other_kib_s) | ForEach-Object -Begin { $acc = $null } -Process {
            if ($null -eq $acc) { $acc = [double[]]$_.Clone() } else { for ($i = 0; $i -lt $acc.Count; $i++) { $acc[$i] += $_[$i] } } } -End { , $acc })
    $t = Col $r elapsed_s
    $line = '| {0} | {1} ({2}) | {3} | {4} | {5} | {6} | {7} | {8} | {9} | {10} | {11} | {12} | {13} | {14} | {15} | {16} | {17} | {18} | {19} |' -f `
        $r[0].scenario, ($r[0].proc -replace '\.exe$', ''), $r[0].pid, $r.Count,
        (F $cpu.mean 3), (F $cpu.p95 3), (F $cpu.max 3), (F $tick.mean 3), (F $cs.mean 1), (F $cs.p95 1),
        (F $ws.mean 1), (F $ws.max 1), (F $pv.max 1), (F $h.mean 0), (F $h.max 0), (F $th.max 0),
        (F $ops.mean 1), (F $kib.mean 1), (F (Slope $t (Col $r ws_mib)) 2), (F (Slope $t (Col $r handles)) 1)
    [void]$out.AppendLine($line)
}
if ($OutMd) { Set-Content -Path $OutMd -Value $out.ToString() -Encoding utf8 } else { $out.ToString() }
