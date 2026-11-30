<#
.SYNOPSIS
  Keeps the Rust build output of this repo under a size cap (default 5 GB).

.DESCRIPTION
  Measures every cargo target directory the repo builds into (the workspace
  target and the vendored Mullvad tree's target). When their combined size is
  over -MaxGB, runs `cargo clean` on each one.

  Used two ways:
    * by hand:            pwsh -File scripts/target-guard.ps1 [-MaxGB 5] [-WhatIf]
    * as a Claude Code PostToolUse hook (-Hook): reads the hook JSON on stdin
      and only measures when the shell command that just ran mentions cargo,
      so ordinary commands stay fast.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [double]$MaxGB = 5,
    [switch]$Hook
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot

if ($Hook) {
    $raw = [Console]::In.ReadToEnd()
    try { $cmd = ($raw | ConvertFrom-Json).tool_input.command } catch { $cmd = $null }
    if (-not $cmd -or $cmd -notmatch '\bcargo\b|build-mullvad-daemon') { exit 0 }
}

# Manifest -> target dir pairs. Respect CARGO_TARGET_DIR for the workspace.
$wsTarget = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $repo 'target' }
$trees = @(
    @{ Manifest = Join-Path $repo 'Cargo.toml'; Target = $wsTarget },
    @{ Manifest = Join-Path $repo 'third_party/mullvadvpn-app/Cargo.toml'
       Target   = Join-Path $repo 'third_party/mullvadvpn-app/target' }
)

function Get-DirBytes([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return 0 }
    $sum = (Get-ChildItem -LiteralPath $path -Recurse -File -Force -ErrorAction SilentlyContinue |
            Measure-Object Length -Sum).Sum
    if ($sum) { [int64]$sum } else { 0 }
}

$total = 0
foreach ($t in $trees) { $t.Bytes = Get-DirBytes $t.Target; $total += $t.Bytes }
$totalGB = [math]::Round($total / 1GB, 2)
$limit = [int64]($MaxGB * 1GB)

if ($total -le $limit) {
    if (-not $Hook) { Write-Host "target-guard: $totalGB GB of $MaxGB GB used; nothing to clean." }
    exit 0
}

$msg = "target-guard: build output is $totalGB GB, over the $MaxGB GB cap; running cargo clean."
if ($Hook) { [Console]::Error.WriteLine($msg) } else { Write-Host $msg }

# Clean the largest tree first and stop as soon as the total fits, so a build
# running in the other tree is left alone when possible.
$remaining = $total
foreach ($t in ($trees | Sort-Object { $_.Bytes } -Descending)) {
    if ($remaining -le $limit) { break }
    if ($t.Bytes -eq 0 -or -not (Test-Path -LiteralPath $t.Manifest)) { continue }
    $remaining -= $t.Bytes
    if ($PSCmdlet.ShouldProcess($t.Target, 'cargo clean')) {
        & cargo clean --manifest-path $t.Manifest --target-dir $t.Target 2>&1 | Out-Null
        if ($LASTEXITCODE -ne 0 -and (Test-Path -LiteralPath $t.Target)) {
            # cargo clean can fail on a half-written tree; fall back to removal.
            Remove-Item -LiteralPath $t.Target -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

$after = 0
foreach ($t in $trees) { $after += Get-DirBytes $t.Target }
$done = "target-guard: now $([math]::Round($after / 1GB, 2)) GB."
if ($Hook) { [Console]::Error.WriteLine($done) } else { Write-Host $done }
exit 0
