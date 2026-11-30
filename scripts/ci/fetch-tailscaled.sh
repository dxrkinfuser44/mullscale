#!/usr/bin/env bash
# Downloads the tailscaled version named in packaging/checksums.toml and
# stages it only if it matches the reviewed digest there. Fails closed while
# the digest is unpinned.
#
# This checks the digest only; it does not verify a vendor signature.
#
# Usage: fetch-tailscaled.sh [--target <triple>] [--out <dir>]
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
manifest="$root/packaging/checksums.toml"
target="$(uname -m)-unknown-linux-gnu"
out=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --target) target="$2"; shift 2 ;;
    --out) out="$2"; shift 2 ;;
    *) echo "Usage: $0 [--target <triple>] [--out <dir>]" >&2; exit 2 ;;
  esac
done
case "$target" in
  x86_64-unknown-linux-gnu) arch=amd64 ;;
  aarch64-unknown-linux-gnu) arch=arm64 ;;
  *) echo "ERROR: unsupported target $target" >&2; exit 1 ;;
esac
out="${out:-$root/target/bundle/$target}"

pins="$(python3 - "$manifest" "$target" <<'PY'
import pathlib
import re
import sys
import tomllib

data = tomllib.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
version = data["upstream"]["tailscaled"]["version"]
digest = next(
    a["sha256"]
    for a in data["artifacts"]
    if a["name"] == "tailscaled" and a["target"] == sys.argv[2]
)
if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
    sys.exit(f"ERROR: bad tailscaled version {version!r}")
if not re.fullmatch(r"[0-9a-f]{64}", digest):
    sys.exit(f"ERROR: tailscaled digest for {sys.argv[2]} is not pinned")
print(version, digest)
PY
)"
read -r version digest <<<"${pins//$'\r'/}"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
name="tailscale_${version}_${arch}"
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
  -o "$work/$name.tgz" "https://pkgs.tailscale.com/stable/$name.tgz"
tar -xzf "$work/$name.tgz" -C "$work" "$name/tailscaled"
actual="$(sha256sum "$work/$name/tailscaled" | cut -d' ' -f1)"
if [[ "$actual" != "$digest" ]]; then
  echo "ERROR: tailscaled $version digest mismatch: expected $digest, got $actual" >&2
  exit 1
fi
mkdir -p "$out"
install -m755 "$work/$name/tailscaled" "$out/tailscaled"
echo "staged $out/tailscaled ($version)"
