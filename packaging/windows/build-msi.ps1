[CmdletBinding()]
param(
    [string]$ProductVersion = "0.1.0",
    [string]$Target = "x86_64-pc-windows-msvc",
    [string]$BundleDir = "",
    [string]$OutputMsi = "",
    # CI test builds only: passed to verify-checksums.ps1, which then accepts
    # artifacts that are still unpinned in packaging/checksums.toml (it prints
    # their digests). The default MSI name says so. Never for a release.
    [switch]$AllowUnreviewedForCiTest
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
if ([string]::IsNullOrWhiteSpace($BundleDir)) {
    $BundleDir = Join-Path $RepoRoot "dist\windows"  # staged by scripts\build-mullvad-daemon.ps1 and scripts\ci\fetch-tailscaled.ps1
}
if ([string]::IsNullOrWhiteSpace($OutputMsi)) {
    $suffix = if ($AllowUnreviewedForCiTest) { "-UNREVIEWED-CI-TEST" } else { "" }
    $OutputMsi = Join-Path $RepoRoot "target\release\burrow-$ProductVersion-$Target$suffix.msi"
}

& (Join-Path $RepoRoot "scripts\ci\verify-checksums.ps1") -Target $Target -StagingDir $BundleDir -AllowUnreviewedForCiTest:$AllowUnreviewedForCiTest
if ($LASTEXITCODE -ne 0) {
    throw "Bundled binary checksum verification failed."
}

. (Join-Path $RepoRoot "scripts\ci\repro-env.ps1")

cargo build --release --locked --target $Target -p burrow-service -p burrow-cli -p burrow-ui
if ($LASTEXITCODE -ne 0) {
    throw "Cargo release build failed."
}

$CargoTargetDir = Join-Path $RepoRoot "target\$Target\release"
$WxsPath = Join-Path $PSScriptRoot "burrow.wxs"

wix build $WxsPath `
    -arch x64 `
    -d "ProductVersion=$ProductVersion" `
    -d "RepoRoot=$RepoRoot" `
    -d "CargoTargetDir=$CargoTargetDir" `
    -d "BundleDir=$BundleDir" `
    -o $OutputMsi

if ($LASTEXITCODE -ne 0) {
    throw "WiX MSI build failed."
}

Write-Host "Built MSI: $OutputMsi"
