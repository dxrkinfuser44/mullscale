#!/usr/bin/env bash
# CI helper: materialise only the parts of third_party/mullvadvpn-app that the
# Rust workspace reads (the management-interface proto and the WFP GUID
# source), at the pinned commit recorded in the superproject, with the Burrow
# patch series applied to those paths.
#
# A full submodule checkout fails on Windows runners (upstream's desktop tree
# has paths longer than MAX_PATH) and is far larger than what the build needs.
#
# Usage: scripts/ci/fetch-upstream-sparse.sh
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$root"
sub=third_party/mullvadvpn-app
url="$(git config -f .gitmodules submodule.$sub.url)"
sha="$(git ls-tree HEAD "$sub" | awk '{print $3}')"
paths=(mullvad-management-interface/proto windows/winfw/src/winfw)

rm -rf "$sub"
mkdir -p "$sub"
git -C "$sub" init -q
git -C "$sub" config core.longpaths true
git -C "$sub" remote add origin "$url"
git -C "$sub" sparse-checkout set --no-cone "${paths[@]/%//}"
git -C "$sub" fetch -q --depth 1 --filter=blob:none origin "$sha"
git -C "$sub" checkout -q FETCH_HEAD

include=()
for p in "${paths[@]}"; do include+=(--include="$p/*"); done
for patch in patches/mullvad/*.patch; do
  git -C "$sub" apply --whitespace=nowarn "${include[@]}" "$root/$patch"
done
echo "upstream $sha: sparse paths ${paths[*]} with $(ls patches/mullvad/*.patch | wc -l) patches applied"
