#Requires -Version 5.1
<#
.SYNOPSIS
  Builds the patched VPN daemon (BurrowVpnd) for Windows and stages it in dist\windows.
.DESCRIPTION
  Windows counterpart of scripts/build-mullvad-daemon.sh:

  1. Checks that the recorded submodule commit equals docs/upstream/PINNED_REV.
  2. Applies patches/mullvad/*.patch with `git am` onto a throwaway clone of
     third_party/mullvadvpn-app at the pinned commit (the submodule is not modified).
  3. Checks the build prerequisites and stops with instructions if one is missing.
  4. Builds winfw.dll (MSBuild, C++) and mullvad-daemon + mullvad-setup (cargo, release).
  5. Stages the outputs in dist\windows\ with an attestation file.

  Nothing is installed system-wide: no services, drivers, PATH changes or
  toolchain installs. Missing tools are reported, never fetched.
.PARAMETER Source
  Upstream git checkout to clone from (default: the submodule).
.PARAMETER Out
  Staging directory (default: <repo>\dist\windows).
.PARAMETER ApplyOnly
  Stop after the patch series has been applied and print the tree hashes.
.PARAMETER KeepWorkTree
  Keep the temporary patched tree (for debugging a failed build).
#>
[CmdletBinding()]
param(
    [string]$Source,
    [string]$Out,
    [switch]$ApplyOnly,
    [switch]$KeepWorkTree
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

$Target = 'x86_64-pc-windows-msvc'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$Submodule = 'third_party/mullvadvpn-app'
if (-not $Source) { $Source = Join-Path $Root $Submodule }
if (-not $Out) { $Out = Join-Path $Root 'dist\windows' }
$PatchDir = Join-Path $Root 'patches\mullvad'

function Stop-Missing([string]$What, [string]$How) {
    throw "MISSING PREREQUISITE: $What`n  $How"
}

function Invoke-Native([string]$Exe, [string[]]$Arguments, [string]$WorkDir) {
    if ($WorkDir) { Push-Location -LiteralPath $WorkDir }
    try {
        & $Exe @Arguments
        if ($LASTEXITCODE -ne 0) { throw "$Exe $($Arguments -join ' ') failed with exit code $LASTEXITCODE" }
    }
    finally { if ($WorkDir) { Pop-Location } }
}

# --- Pin ---------------------------------------------------------------
$pinFile = Get-Content -LiteralPath (Join-Path $Root 'docs\upstream\PINNED_REV')
$pinned = ($pinFile | Where-Object { $_ -match '^commit=([0-9a-f]{40})\s*$' } | ForEach-Object { $Matches[1] } | Select-Object -First 1)
if (-not $pinned) { throw 'no commit= in docs/upstream/PINNED_REV' }

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    Stop-Missing 'git' 'Install Git for Windows (https://git-scm.com/download/win) and reopen the shell.'
}
& git -C $Root rev-parse --is-inside-work-tree 2>$null | Out-Null
if ($LASTEXITCODE -eq 0) {
    $gitlink = ((& git -C $Root ls-tree HEAD $Submodule) -split '\s+')[2]
    if ($gitlink -ne $pinned) { throw "submodule is recorded at '$gitlink' but PINNED_REV says $pinned" }
}
# Without its own .git, git would silently answer for the enclosing repository.
if (-not (Test-Path -LiteralPath (Join-Path $Source '.git'))) {
    throw "$Source is not a git checkout (run: git submodule update --init $Submodule)"
}
& git -C $Source cat-file -e "$pinned^{commit}" 2>$null
if ($LASTEXITCODE -ne 0) { throw "$Source does not contain $pinned" }

# --- Apply the series (same as scripts/ci/apply-patches.sh) -------------
$patches = @(Get-ChildItem -LiteralPath $PatchDir -Filter '*.patch' | Sort-Object Name)
if (-not $patches.Count) { throw "no patches in $PatchDir" }

# Short path: MSBuild and some cargo build scripts fail on long paths.
$work = Join-Path ([IO.Path]::GetTempPath()) ("burrow-vpnd-" + [Guid]::NewGuid().ToString('N').Substring(0, 8))
$tree = Join-Path $work 'src'
New-Item -ItemType Directory -Path $work | Out-Null
try {
    Invoke-Native git @('clone', '-q', '--shared', '--no-checkout', '-c', 'core.autocrlf=false', '-c', 'core.longpaths=true', $Source, $tree)
    Invoke-Native git @('-C', $tree, 'checkout', '-q', '--detach', $pinned)
    Invoke-Native git (@('-C', $tree, '-c', 'user.name=burrow-build', '-c', 'user.email=build@burrow.invalid', 'am', '-q', '--no-3way') + @($patches.FullName))
    $treeHash = (& git -C $tree rev-parse 'HEAD^{tree}').Trim()
    Write-Host "applied $($patches.Count) patches; tree $treeHash"

    # Carriage returns are dropped so the hash does not depend on core.autocrlf.
    $sha = [Security.Cryptography.SHA256]::Create()
    $buf = New-Object IO.MemoryStream
    foreach ($p in $patches) {
        $bytes = [IO.File]::ReadAllBytes($p.FullName) | Where-Object { $_ -ne 13 }
        if ($bytes) { $buf.Write([byte[]]$bytes, 0, @($bytes).Count) }
    }
    $seriesHash = (($sha.ComputeHash($buf.ToArray()) | ForEach-Object { $_.ToString('x2') }) -join '')

    if ($ApplyOnly) {
        Write-Host "pinned=$pinned"
        Write-Host "patched_tree=$treeHash"
        Write-Host "patch_series_sha256=$seriesHash"
        return
    }

    if ($env:OS -ne 'Windows_NT') { throw 'this script builds the Windows daemon only; use scripts/build-mullvad-daemon.sh elsewhere' }

    # --- Prerequisites (checked before any build step) -----------------
    if (-not (Get-Command cargo -ErrorAction SilentlyContinue) -or -not (Get-Command rustup -ErrorAction SilentlyContinue)) {
        Stop-Missing 'Rust (rustup + cargo)' 'Install rustup from https://rustup.rs, choose the default x86_64-pc-windows-msvc host, and reopen the shell.'
    }
    $toolchainFile = Join-Path $tree 'rust-toolchain.toml'
    Push-Location -LiteralPath $tree
    try {
        $active = (& rustup show active-toolchain 2>&1 | Out-String).Trim()
        $targets = (& rustup target list --installed 2>&1 | Out-String)
    }
    finally { Pop-Location }
    if ($LASTEXITCODE -ne 0 -or $active -match 'not installed|error') {
        Stop-Missing "the Rust toolchain pinned by upstream ($toolchainFile)" "Run in $tree (or the submodule): rustup show   # installs the pinned toolchain`n  Output was: $active"
    }
    if ($targets -notmatch [regex]::Escape($Target)) {
        Stop-Missing "Rust target $Target" "rustup target add $Target   (for the toolchain shown by 'rustup show active-toolchain' in the submodule)"
    }

    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path -LiteralPath $vswhere)) {
        Stop-Missing 'Visual Studio Build Tools (MSBuild + MSVC C++)' 'Install "Build Tools for Visual Studio 2022" with the workloads "Desktop development with C++" (MSVC v143, Windows 11 SDK). https://visualstudio.microsoft.com/downloads/'
    }
    $msbuild = & $vswhere -latest -products * -requires Microsoft.Component.MSBuild Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -find 'MSBuild\**\Bin\amd64\MSBuild.exe' | Select-Object -First 1
    if (-not $msbuild) {
        Stop-Missing 'MSBuild with the MSVC x64 C++ tools' 'In Visual Studio Installer, modify Build Tools 2022 and add "MSVC v143 - VS 2022 C++ x64/x86 build tools" and a Windows 10/11 SDK.'
    }

    if (-not $env:PROTOC -or -not (Test-Path -LiteralPath $env:PROTOC -PathType Leaf)) {
        Stop-Missing 'protoc (Protocol Buffers compiler)' 'Download protoc-<version>-win64.zip from https://github.com/protocolbuffers/protobuf/releases, unpack it, and set $env:PROTOC to the full path of bin\protoc.exe.'
    }

    # Mullvad's prebuilt, signed binaries come from the dist-assets/binaries
    # submodule; winfw.sln also builds libwfp and libcommon from the
    # windows/libwfp and windows/windows-libraries submodules.
    foreach ($sm in 'dist-assets/binaries', 'windows/libwfp', 'windows/windows-libraries') {
        & git -C $tree -c core.longpaths=true submodule update -q --init --depth 1 $sm
        if ($LASTEXITCODE -ne 0) {
            Stop-Missing "$sm (upstream submodule)" "Make the submodule fetchable (network access to github.com/mullvad), then rerun. Tried: git -C $tree submodule update --init $sm"
        }
    }
    $binDir = Join-Path $tree "dist-assets\binaries\$Target"
    # The daemon loads <resource dir>\wireguard.dll (talpid-wireguard) and
    # wintun.dll for its userspace tun; the stock installer ships both.
    $wgNt = Join-Path $binDir 'wireguard-nt\wireguard.dll'
    $wintun = Join-Path $binDir 'wintun\wintun.dll'
    $splitTunnel = Join-Path $binDir 'split-tunnel\mullvad-split-tunnel.sys'
    foreach ($req in @($wgNt, $wintun, $splitTunnel)) {
        if (-not (Test-Path -LiteralPath $req -PathType Leaf)) {
            Stop-Missing (Split-Path -Leaf $req) "Expected at $req (from the mullvadvpn-app-binaries submodule at the pinned commit). Check that dist-assets/binaries checked out fully."
        }
    }

    # --- Build ---------------------------------------------------------
    . (Join-Path $Root 'scripts\ci\repro-env.ps1')
    $env:SOURCE_DATE_EPOCH = (& git -C $tree log -1 --format=%ct $pinned).Trim()
    # RUSTFLAGS replaces upstream's [target.*] rustflags in .cargo/config.toml,
    # so its static CRT (no vcruntime140.dll needed at run time) is repeated here.
    $env:RUSTFLAGS = "$($env:RUSTFLAGS) -Ctarget-feature=+crt-static --remap-path-prefix=$tree=/build/mullvad".Trim()
    Remove-Item Env:RUSTUP_TOOLCHAIN -ErrorAction SilentlyContinue

    # winfw.dll: upstream's C++ WFP module, linked by talpid-core.
    $winfwSln = Join-Path $tree 'windows\winfw\winfw.sln'
    if (-not (Test-Path -LiteralPath $winfwSln)) {
        $winfwSln = Get-ChildItem -LiteralPath (Join-Path $tree 'windows\winfw') -Filter '*.sln' | Select-Object -First 1 -ExpandProperty FullName
    }
    if (-not $winfwSln) { throw "no winfw solution under $tree\windows\winfw (upstream layout changed?)" }
    Invoke-Native $msbuild @($winfwSln, '/m', '/nologo', '/p:Configuration=Release', '/p:Platform=x64', '/t:Build')

    $targetDir = Join-Path $Root 'target\mullvad-daemon-windows'
    $env:CARGO_TARGET_DIR = $targetDir
    try {
        Invoke-Native cargo @('build', '--release', '--locked', '--target', $Target, '-p', 'mullvad-daemon', '--bin', 'mullvad-daemon') $tree
        Invoke-Native cargo @('build', '--release', '--locked', '--target', $Target, '-p', 'mullvad-setup', '--bin', 'mullvad-setup') $tree
    }
    finally { Remove-Item Env:CARGO_TARGET_DIR -ErrorAction SilentlyContinue }

    $rel = Join-Path $targetDir "$Target\release"
    $winfwDll = Get-ChildItem -LiteralPath (Join-Path $tree 'windows') -Recurse -Filter 'winfw.dll' |
        Where-Object { $_.FullName -match 'x64.*Release|Release.*x64' } | Select-Object -First 1
    if (-not $winfwDll) { throw 'winfw.dll was not produced by MSBuild' }

    # --- Stage ---------------------------------------------------------
    New-Item -ItemType Directory -Force -Path $Out | Out-Null
    $staged = [ordered]@{
        'burrow-mullvad-daemon.exe' = Join-Path $rel 'mullvad-daemon.exe'
        'burrow-mullvad-setup.exe'  = Join-Path $rel 'mullvad-setup.exe'
        'winfw.dll'                 = $winfwDll.FullName
        'wireguard.dll'             = $wgNt
        'wintun.dll'                = $wintun
        # Staged for completeness; the MSI does not ship it (Mode B is refused,
        # and patch 0012 never re-points another install's driver).
        'mullvad-split-tunnel.sys'  = $splitTunnel
    }
    $digests = [ordered]@{}
    foreach ($name in $staged.Keys) {
        $dest = Join-Path $Out $name
        Copy-Item -LiteralPath $staged[$name] -Destination $dest -Force
        $digests[$name] = (Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    $rustc = (& rustc -V 2>$null | Out-String).Trim()
    $lines = @(
        "target=$Target",
        "pinned_commit=$pinned",
        "patched_tree=$treeHash",
        "patch_series_sha256=$seriesHash",
        "rustc=$rustc",
        "msbuild=$msbuild"
    ) + @($digests.Keys | ForEach-Object { "sha256 $_=$($digests[$_])" })
    [IO.File]::WriteAllText((Join-Path $Out 'burrow-mullvad-daemon.attestation'), (($lines -join "`n") + "`n"))
    Write-Host "staged in $Out"
    $digests.Keys | ForEach-Object { Write-Host "sha256 $($digests[$_])  $_" }
    Write-Host 'Commit the burrow-mullvad-daemon.exe digest to packaging/checksums.toml only after review.'
}
finally {
    if ($KeepWorkTree) { Write-Host "kept $work" }
    else { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
}
