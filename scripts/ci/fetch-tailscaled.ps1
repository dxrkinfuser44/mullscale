#Requires -Version 5.1
<#
.SYNOPSIS
  Downloads tailscaled.exe for Windows at the pinned version and stages it in dist\windows.
.DESCRIPTION
  Reads the x86_64-pc-windows-msvc tailscaled entry in packaging/checksums.toml
  (version, source_file, msi_sha256, sha256), downloads the official MSI from
  pkgs.tailscale.com, checks the MSI digest, extracts it as an administrative
  image (`msiexec /a`: files only, nothing is installed, no service, no
  driver), checks the Authenticode signature and the tailscaled.exe digest, and
  stages tailscaled.exe. Fails closed on a placeholder digest, a version that
  burrow-service does not support, or any mismatch.

  Only Burrow's copy is staged; the installed Tailscale app is never touched.
.PARAMETER Out
  Staging directory (default: <repo>\dist\windows).
.PARAMETER Manifest
  Checksum manifest (default: packaging\checksums.toml).
#>
[CmdletBinding()]
param(
    [string]$Out,
    [string]$Manifest
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3

$Target = 'x86_64-pc-windows-msvc'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if (-not $Out) { $Out = Join-Path $Root 'dist\windows' }
if (-not $Manifest) { $Manifest = Join-Path $Root 'packaging\checksums.toml' }

# Minimal reader for the [[artifacts]] tables (no TOML module on stock Windows).
function Get-ArtifactEntry([string]$Path, [string]$Name, [string]$Triple) {
    $entries = @()
    $cur = $null
    foreach ($line in Get-Content -LiteralPath $Path) {
        $l = $line.Trim()
        if ($l -eq '[[artifacts]]') { $cur = @{}; $entries += $cur; continue }
        if ($l -match '^\[') { $cur = $null; continue }
        if ($null -ne $cur -and $l -match '^([A-Za-z0-9_]+)\s*=\s*"([^"]*)"\s*(#.*)?$') { $cur[$Matches[1]] = $Matches[2] }
    }
    $hit = @($entries | Where-Object { $_['name'] -eq $Name -and $_['target'] -eq $Triple })
    if ($hit.Count -ne 1) { throw "expected exactly one '$Name' artifact for $Triple in $Path, found $($hit.Count)" }
    return $hit[0]
}

$entry = Get-ArtifactEntry $Manifest 'tailscaled' $Target
foreach ($k in 'version', 'source_file', 'msi_sha256', 'sha256', 'filename') {
    if (-not $entry.ContainsKey($k) -or -not $entry[$k]) { throw "tailscaled ($Target) has no '$k' in $Manifest" }
}
$version = $entry['version']
$msiName = $entry['source_file']
$hexRe = '^[0-9a-f]{64}$'
foreach ($k in 'msi_sha256', 'sha256') {
    if ($entry[$k] -cnotmatch $hexRe) {
        throw "tailscaled ($Target) $k is not pinned ('$($entry[$k])'): replace the placeholder with a reviewed digest in $Manifest"
    }
}
if ($version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+$') { throw "bad tailscaled version '$version'" }
if ($msiName -ne "tailscale-setup-$version-amd64.msi") { throw "source_file '$msiName' does not match version $version" }
if ($entry['filename'] -ne 'tailscaled.exe') { throw "unexpected filename '$($entry['filename'])'" }

# Must be a version burrow-service accepts (SUPPORTED_TAILSCALE_VERSIONS).
$detect = Join-Path $Root 'crates\burrow-service\src\detect.rs'
if (Test-Path -LiteralPath $detect) {
    $supported = Select-String -LiteralPath $detect -Pattern 'SUPPORTED_TAILSCALE_VERSIONS:.*=\s*&\[(.*)\];' | Select-Object -First 1
    if (-not $supported -or $supported.Matches[0].Groups[1].Value -notmatch ('"' + [regex]::Escape($version) + '"')) {
        throw "tailscaled $version is not in SUPPORTED_TAILSCALE_VERSIONS ($detect)"
    }
}

$work = Join-Path ([IO.Path]::GetTempPath()) ('burrow-tsd-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $msi = Join-Path $work $msiName
    $url = "https://pkgs.tailscale.com/stable/$msiName"
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $ProgressPreference = 'SilentlyContinue'
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $msi
    $msiDigest = (Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($msiDigest -ne $entry['msi_sha256']) {
        throw "MSI digest mismatch for $msiName`: expected $($entry['msi_sha256']), got $msiDigest"
    }

    # Administrative image: copies the files out of the MSI; installs nothing.
    $image = Join-Path $work 'image'
    $log = Join-Path $work 'msiexec.log'
    $p = Start-Process -FilePath msiexec.exe -Wait -PassThru -WindowStyle Hidden -ArgumentList @(
        '/a', "`"$msi`"", '/qn', "TARGETDIR=`"$image`"", '/l*', "`"$log`"")
    if ($p.ExitCode -ne 0) { throw "msiexec /a failed with exit code $($p.ExitCode) (log: $log)" }
    $exe = @(Get-ChildItem -LiteralPath $image -Recurse -Filter 'tailscaled.exe')
    if ($exe.Count -ne 1) { throw "expected one tailscaled.exe in the MSI image, found $($exe.Count)" }

    $sig = Get-AuthenticodeSignature -LiteralPath $exe[0].FullName
    if ($sig.Status -ne 'Valid') { throw "tailscaled.exe Authenticode signature is $($sig.Status)" }
    $digest = (Get-FileHash -LiteralPath $exe[0].FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($digest -ne $entry['sha256']) {
        throw "tailscaled $version digest mismatch: expected $($entry['sha256']), got $digest"
    }

    New-Item -ItemType Directory -Force -Path $Out | Out-Null
    Copy-Item -LiteralPath $exe[0].FullName -Destination (Join-Path $Out 'tailscaled.exe') -Force
    Write-Host "staged $(Join-Path $Out 'tailscaled.exe') ($version, signer: $($sig.SignerCertificate.Subject))"
}
finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
