#!/usr/bin/env bash
# Builds the release source tarball the RPM spec consumes: Burrow at <ref>
# with the pinned upstream submodule and both .git directories, so the daemon
# build can check the pin and apply the patch series.
#
# Usage: make-source-tarball.sh <ref> <version> [out-dir]
set -euo pipefail

if [[ $# -lt 2 || $# -gt 3 ]]; then
  echo "Usage: $0 <ref> <version> [out-dir]" >&2
  exit 2
fi
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
commit="$(git -C "$root" rev-parse --verify "$1^{commit}")"
name="burrow-$2"
mkdir -p "${3:-$root/target/source}"
out="$(cd "${3:-$root/target/source}" && pwd)"
sub="third_party/mullvadvpn-app"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
git clone -q --no-local -c core.autocrlf=false "$root" "$work/$name"
cd "$work/$name"
git checkout -q --detach "$commit"
git submodule init -q "$sub"
# Taken from the local checkout, which must already contain the pinned commit.
git config "submodule.$sub.url" "$root/$sub"
git -c protocol.file.allow=always -c core.autocrlf=false submodule update -q "$sub"
# Do not ship the builder's local paths.
git remote remove origin
git config --remove-section "submodule.$sub"
git -C "$sub" remote remove origin
rm -rf .git/logs .git/modules/"$sub"/logs

epoch="$(git log -1 --format=%ct)"
tar -C "$work" --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
  -czf "$out/$name-full.tar.gz" "$name"
sha256sum "$out/$name-full.tar.gz"
