#!/usr/bin/env bash
set -euo pipefail

# Verify bundled third-party binaries against packaging/checksums.toml.
# Fails closed on missing files, malformed/unpinned digests, or SHA-256 mismatch.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
MANIFEST="${REPO_ROOT}/packaging/checksums.toml"
TARGET=""
STAGING_DIR=""

usage() {
  cat <<EOF
Usage: $0 [--target <triple>] [--dir <staging_dir>] [--manifest <checksums.toml>]
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)
      TARGET="$2"
      shift 2
      ;;
    --dir)
      STAGING_DIR="$2"
      shift 2
      ;;
    --manifest)
      MANIFEST="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$TARGET" ]]; then
  ARCH="$(uname -m)"
  case "$ARCH" in
    x86_64|amd64) TARGET="x86_64-unknown-linux-gnu" ;;
    aarch64|arm64) TARGET="aarch64-unknown-linux-gnu" ;;
    *)
      echo "Unsupported host architecture: $ARCH" >&2
      exit 1
      ;;
  esac
fi

if [[ -z "$STAGING_DIR" ]]; then
  STAGING_DIR="${REPO_ROOT}/target/bundle/${TARGET}"
fi

if [[ ! -f "$MANIFEST" ]]; then
  echo "ERROR: Checksum manifest not found: $MANIFEST" >&2
  exit 1
fi

if [[ ! -d "$STAGING_DIR" ]]; then
  echo "ERROR: Staging directory not found: $STAGING_DIR" >&2
  exit 1
fi

python3 - "$MANIFEST" "$TARGET" "$STAGING_DIR" "${REPO_ROOT}/docs/upstream/PINNED_REV" <<'PY'
import hashlib
import pathlib
import re
import sys
import tomllib

manifest_path = pathlib.Path(sys.argv[1])
target = sys.argv[2]
staging_dir = pathlib.Path(sys.argv[3])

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

    if not hex_re.match(expected):
        print(f"ERROR: {name} ({filename}) has invalid or unpinned sha256: '{entry['sha256']}'", file=sys.stderr)
        failed = True
        continue

    if not artifact_path.is_file():
        print(f"ERROR: Missing bundled binary: {artifact_path}", file=sys.stderr)
        failed = True
        continue

    h = hashlib.sha256()
    with artifact_path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    actual = h.hexdigest().lower()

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
PY
