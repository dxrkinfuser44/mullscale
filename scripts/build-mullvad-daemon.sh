#!/usr/bin/env bash
# Builds burrow-mullvad-daemon from the pinned upstream commit plus
# patches/mullvad, and records what it was built from. Linux only.
#
# Usage: build-mullvad-daemon.sh [--target <triple>] [--source <git-dir>]
#                                [--out <dir>] [--apply-only]
#
# --source defaults to the submodule. Another checkout must contain the
# commit in docs/upstream/PINNED_REV. --apply-only stops after the patch
# series has been applied.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
submodule="third_party/mullvadvpn-app"
source_repo="$root/$submodule"
target=""
out=""
apply_only=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target) target="$2"; shift 2 ;;
    --source) source_repo="$2"; shift 2 ;;
    --out) out="$2"; shift 2 ;;
    --apply-only) apply_only=1; shift ;;
    -h|--help) sed -n '2,11p' "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

pinned="$(sed -n 's/^commit=\([0-9a-f]\{40\}\).*/\1/p' "$root/docs/upstream/PINNED_REV")"
[[ -n "$pinned" ]] || { echo "ERROR: no commit= in PINNED_REV" >&2; exit 1; }

# In a git checkout of Burrow, the recorded submodule commit must be the pin.
if git -C "$root" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  gitlink="$(git -C "$root" ls-tree HEAD "$submodule" | awk '{print $3}')"
  if [[ "$gitlink" != "$pinned" ]]; then
    echo "ERROR: submodule is recorded at '$gitlink' but PINNED_REV says $pinned" >&2
    exit 1
  fi
fi
# Without its own .git, git would silently answer for an enclosing repository.
if [[ ! -e "$source_repo/.git" ]]; then
  echo "ERROR: $source_repo is not a git checkout (git submodule update --init $submodule)" >&2
  exit 1
fi
git -C "$source_repo" cat-file -e "${pinned}^{commit}" \
  || { echo "ERROR: $source_repo does not contain $pinned" >&2; exit 1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
tree="$work/src"
bash "$root/scripts/ci/apply-patches.sh" "$source_repo" "$pinned" "$tree"
tree_hash="$(git -C "$tree" rev-parse 'HEAD^{tree}')"
# Carriage returns are dropped so the hash does not depend on core.autocrlf.
series_hash="$(cat "$root"/patches/mullvad/*.patch | tr -d '\r' | sha256sum | cut -d' ' -f1)"

if [[ "$apply_only" -eq 1 ]]; then
  echo "pinned=$pinned"
  echo "patched_tree=$tree_hash"
  echo "patch_series_sha256=$series_hash"
  exit 0
fi

[[ "$(uname -s)" == "Linux" ]] || { echo "ERROR: only Linux builds are implemented" >&2; exit 1; }
target="${target:-$(uname -m)-unknown-linux-gnu}"
case "$target" in
  x86_64-unknown-linux-gnu|aarch64-unknown-linux-gnu) ;;
  *) echo "ERROR: unsupported target $target" >&2; exit 1 ;;
esac
out="${out:-$root/target/bundle/$target}"

# Static libmnl/libnftnl used by upstream's .cargo/config.toml.
git -C "$tree" submodule update -q --init --depth 1 dist-assets/binaries

# shellcheck source=ci/repro-env.sh
source "$root/scripts/ci/repro-env.sh"
SOURCE_DATE_EPOCH="$(git -C "$tree" log -1 --format=%ct "$pinned")"
export SOURCE_DATE_EPOCH
export RUSTFLAGS="${RUSTFLAGS} --remap-path-prefix=${tree}=/build/mullvad"

target_dir="$root/target/mullvad-daemon"
# Run inside the tree so upstream's own toolchain pin and config apply.
(
  cd "$tree"
  unset RUSTUP_TOOLCHAIN
  CARGO_TARGET_DIR="$target_dir" \
    cargo build --release --locked --target "$target" -p mullvad-daemon --bin mullvad-daemon
  CARGO_TARGET_DIR="$target_dir"     cargo build --release --locked --target "$target" -p mullvad-api --bin relay_list
)

mkdir -p "$out"
# Bundled relay list, so locations exist before the daemon's first fetch.
# It is current server data, so it is not part of the attested build.
if "$target_dir/$target/release/relay_list" > "$out/relays.json.tmp" && [[ -s "$out/relays.json.tmp" ]]; then
  mv "$out/relays.json.tmp" "$out/relays.json"
  echo "fetched $out/relays.json"
else
  rm -f "$out/relays.json.tmp"
  echo "WARNING: could not fetch the relay list; building without one" >&2
fi
install -m755 "$target_dir/$target/release/mullvad-daemon" "$out/burrow-mullvad-daemon"
digest="$(sha256sum "$out/burrow-mullvad-daemon" | cut -d' ' -f1)"
cat > "$out/burrow-mullvad-daemon.attestation" <<ATTEST
target=$target
pinned_commit=$pinned
patched_tree=$tree_hash
patch_series_sha256=$series_hash
rustc=$(cd "$tree" && rustc -V)
sha256=$digest
ATTEST
echo "built $out/burrow-mullvad-daemon"
echo "sha256 $digest"
echo "Commit the digest to packaging/checksums.toml only after review."
