[CmdletBinding()]
param(
    [string]$Target = "x86_64-pc-windows-msvc",
    [string]$StagingDir = "",
    [string]$Manifest = "",
    # CI test builds only (.github/workflows/windows-e2e.yml): an artifact whose
    # manifest entry is still the UNPINNED placeholder is accepted and its
    # computed digest is printed for review instead of failing. Pinned entries
    # are still checked exactly, and missing files still fail. Never use this
    # for a release: the result is not a verified build.
    [switch]$AllowUnreviewedForCiTest
)

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
if ([string]::IsNullOrWhiteSpace($Manifest)) {
    $Manifest = Join-Path $RepoRoot "packaging\checksums.toml"
}
if ([string]::IsNullOrWhiteSpace($StagingDir)) {
    $StagingDir = Join-Path $RepoRoot "target\bundle\$Target"
}

if (-not (Test-Path -LiteralPath $Manifest -PathType Leaf)) {
    Write-Error "Checksum manifest not found: $Manifest"
    exit 1
}
if (-not (Test-Path -LiteralPath $StagingDir -PathType Container)) {
    Write-Error "Staging directory not found: $StagingDir"
    exit 1
}

$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) {
    $python = Get-Command python3 -ErrorAction SilentlyContinue
}
if (-not $python) {
    Write-Error "Python 3.11+ (with tomllib) is required to parse $Manifest"
    exit 1
}

$pyScript = @'
import hashlib
import pathlib
import re
import sys
import tomllib

manifest_path = pathlib.Path(sys.argv[1])
target = sys.argv[2]
staging_dir = pathlib.Path(sys.argv[3])
allow_unreviewed = len(sys.argv) > 5 and sys.argv[5] == "allow-unreviewed-for-ci-test"

data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
artifacts = [a for a in data.get("artifacts", []) if a.get("target") == target]

if not artifacts:
    print(f"ERROR: No artifacts pinned for target '{target}' in {manifest_path}", file=sys.stderr)
    sys.exit(1)

hex_re = re.compile(r"^[0-9a-f]{64}$")
failed = False

# The daemon version in the manifest must not drift from the pinned source.
pinned = re.search(
    r"^tag=(\S+)\s*$", pathlib.Path(sys.argv[4]).read_text(encoding="utf-8"), re.MULTILINE
)
declared = data.get("upstream", {}).get("mullvad_daemon", {}).get("version")
if pinned is None or declared != pinned.group(1):
    print(
        f"ERROR: upstream.mullvad_daemon.version {declared!r} does not match "
        f"tag= in {sys.argv[4]}",
        file=sys.stderr,
    )
    failed = True

for entry in artifacts:
    name = entry["name"]
    filename = entry["filename"]
    expected = entry["sha256"].strip().lower()
    artifact_path = staging_dir / filename

    if not artifact_path.is_file():
        print(f"ERROR: Missing bundled binary: {artifact_path}", file=sys.stderr)
        failed = True
        continue

    h = hashlib.sha256()
    with artifact_path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    actual = h.hexdigest().lower()

    if not hex_re.match(expected):
        if allow_unreviewed and expected.startswith("unpinned"):
            print(
                f"::warning::CI TEST ONLY, NOT A VERIFIED BUILD: {filename} is unpinned in "
                f"{manifest_path}; computed sha256 {actual} (review before pinning)"
            )
            print(f"UNREVIEWED: {filename} ({actual})")
            continue
        print(f"ERROR: {name} ({filename}) has invalid or unpinned sha256: '{entry['sha256']}'", file=sys.stderr)
        failed = True
        continue

    if actual != expected:
        print(
            f"ERROR: Checksum mismatch for {artifact_path}:\n"
            f"  expected: {expected}\n"
            f"  actual:   {actual}",
            file=sys.stderr,
        )
        failed = True
    else:
        print(f"OK: {filename} ({actual})")

if failed:
    sys.exit(1)
'@

$PinnedRev = Join-Path $RepoRoot "docs\upstream\PINNED_REV"
$pyArgs = @($Manifest, $Target, $StagingDir, $PinnedRev)
if ($AllowUnreviewedForCiTest) {
    Write-Warning "-AllowUnreviewedForCiTest: unpinned artifacts are accepted; this is not a release build."
    $pyArgs += "allow-unreviewed-for-ci-test"
}
$pyScript | & $python.Source - @pyArgs
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}
