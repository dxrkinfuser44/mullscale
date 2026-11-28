# Re-export the Mullvad patch series and verify it applies to the pinned revision.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$sub = Join-Path $root 'third_party/mullvadvpn-app'
$out = Join-Path $root 'patches/mullvad'
$pinned = (Select-String -Path (Join-Path $root 'docs/upstream/PINNED_REV') -Pattern '^commit=(.+)$').Matches[0].Groups[1].Value
function Invoke-Git { git @args; if ($LASTEXITCODE -ne 0) { throw "git $args failed" } }
git -C $sub diff --quiet; $a = $LASTEXITCODE; git -C $sub diff --cached --quiet
if ($a -ne 0 -or $LASTEXITCODE -ne 0) { throw 'submodule has uncommitted changes' }

if (Test-Path $out) { Remove-Item -Recurse -Force $out }
New-Item -ItemType Directory -Force $out | Out-Null
Invoke-Git -C $sub format-patch -q --no-signature --zero-commit "$pinned..HEAD" -o $out
$patches = Get-ChildItem $out -Filter *.patch | Sort-Object Name
Write-Host "exported $($patches.Count) patches"

$wt = Join-Path ([IO.Path]::GetTempPath()) ("burrow-apply-check-" + [guid]::NewGuid())
try {
    Invoke-Git -C $sub worktree add -q --detach $wt $pinned
    Invoke-Git -C $wt -c user.name=refresh -c user.email=refresh@invalid am -q @($patches.FullName)
    $head = git -C $sub rev-parse HEAD
    git -C $wt diff --quiet HEAD $head
    if ($LASTEXITCODE -ne 0) { throw 'applied tree differs from submodule HEAD' }
    Write-Host 'apply check: OK (tree identical to submodule HEAD)'
} finally {
    git -C $sub worktree remove --force $wt 2>$null
    git -C $sub worktree prune
}
