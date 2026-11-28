# Dot-source this file before Windows release Cargo builds:
#   . .\scripts\ci\repro-env.ps1
#   cargo build --release --locked

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path

if ([string]::IsNullOrWhiteSpace($env:SOURCE_DATE_EPOCH)) {
    $git = Get-Command git -ErrorAction SilentlyContinue
    if ($git) {
        $epoch = (& $git.Source -C $RepoRoot log -1 --format=%ct 2>$null)
        if ($LASTEXITCODE -eq 0 -and $epoch) {
            $env:SOURCE_DATE_EPOCH = $epoch.Trim()
        }
    }
    if ([string]::IsNullOrWhiteSpace($env:SOURCE_DATE_EPOCH)) {
        $env:SOURCE_DATE_EPOCH = "1700000000"
    }
}

$env:CARGO_INCREMENTAL = "0"
$cargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE ".cargo" }
$rustcSysroot = (& rustc --print sysroot 2>$null)

$remapFlags = @(
    "--remap-path-prefix=$RepoRoot=/build/burrow",
    "--remap-path-prefix=$cargoHome=/build/cargo"
)
if ($rustcSysroot) {
    $remapFlags += "--remap-path-prefix=$($rustcSysroot.Trim())=/build/rustc"
}

$joinedRemap = $remapFlags -join " "
if ([string]::IsNullOrWhiteSpace($env:RUSTFLAGS)) {
    $env:RUSTFLAGS = $joinedRemap
} else {
    $env:RUSTFLAGS = "$($env:RUSTFLAGS) $joinedRemap"
}

$env:BURROW_CARGO_LOCKED = "--locked"
