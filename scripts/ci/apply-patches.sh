#!/usr/bin/env bash
# Applies patches/mullvad cumulatively with `git am` on a throwaway clone of
# the upstream tree, at a given commit. The source checkout is not modified.
#
# Usage: apply-patches.sh <upstream-git-dir> <commit> <new-dest-dir> [patch-dir]
set -euo pipefail

if [[ $# -lt 3 || $# -gt 4 ]]; then
  echo "Usage: $0 <upstream-git-dir> <commit> <new-dest-dir> [patch-dir]" >&2
  exit 2
fi
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source_repo="$1"
commit="$2"
dest="$3"
patch_dir="$(cd "${4:-$root/patches/mullvad}" && pwd)"

shopt -s nullglob
patches=("$patch_dir"/*.patch)
if [[ ${#patches[@]} -eq 0 ]]; then
  echo "ERROR: no patches in $patch_dir" >&2
  exit 1
fi
if [[ -e "$dest" ]]; then
  echo "ERROR: destination already exists: $dest" >&2
  exit 1
fi

git clone -q --shared --no-checkout \
  -c core.autocrlf=false -c core.longpaths=true "$source_repo" "$dest"
git -C "$dest" checkout -q --detach "$commit"
git -C "$dest" -c user.name=burrow-build -c user.email=build@burrow.invalid \
  am -q --no-3way "${patches[@]}"
echo "applied ${#patches[@]} patches; tree $(git -C "$dest" rev-parse 'HEAD^{tree}')"
