#!/usr/bin/env bash
# Re-export the Mullvad patch series and verify it applies to the pinned revision.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
sub="$root/third_party/mullvadvpn-app"
out="$root/patches/mullvad"
pinned="$(sed -n 's/^commit=//p' "$root/docs/upstream/PINNED_REV")"
[ -n "$pinned" ] || { echo "no commit= in PINNED_REV" >&2; exit 1; }
git -C "$sub" diff --quiet && git -C "$sub" diff --cached --quiet \
  || { echo "submodule has uncommitted changes" >&2; exit 1; }

rm -rf "$out"; mkdir -p "$out"
git -C "$sub" format-patch -q --no-signature --zero-commit "$pinned..HEAD" -o "$out"
echo "exported $(ls "$out" | wc -l) patches"

wt="$(mktemp -d)/apply-check"
cleanup() { git -C "$sub" worktree remove --force "$wt" 2>/dev/null || true; git -C "$sub" worktree prune; }
trap cleanup EXIT
git -C "$sub" worktree add -q --detach "$wt" "$pinned"
git -C "$wt" -c user.name=refresh -c user.email=refresh@invalid am -q "$out"/*.patch
git -C "$wt" diff --quiet HEAD "$(git -C "$sub" rev-parse HEAD)" \
  || { echo "applied tree differs from submodule HEAD" >&2; exit 1; }
echo "apply check: OK (tree identical to submodule HEAD)"
