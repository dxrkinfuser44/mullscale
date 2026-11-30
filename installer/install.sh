#!/usr/bin/env bash
# Installs Burrow on Linux from already-built binaries. See installer/README.md.
#
# By default only files are copied: no service is enabled or started, and the
# official VPN and mesh apps are not touched.
set -euo pipefail
# Installed directories must be traversable whatever the caller's umask is.
umask 022

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
bin_dir="$repo/target/release"
bundle_dir="$repo/target/bundle/$(uname -m)-unknown-linux-gnu"
root=""
client_only=0
enable_services=0
replace_stock=0
allow_unverified=0
assume_yes=0
dry_run=0

# Stock units that conflict with Burrow's daemons.
stock_units=(mullvad-early-boot-blocking.service mullvad-daemon.service tailscaled.service)

usage() {
  cat <<'EOF'
Usage: install.sh [options]

  --bin-dir <dir>       built burrow, burrow-ui, burrow-service (default target/release)
  --bundle-dir <dir>    tailscaled and burrow-mullvad-daemon (default target/bundle/<arch>)
  --client-only         install only the command-line tool and the app
  --enable-services     start Burrow's services at the next boot (read the warning)
  --replace-stock       with --enable-services: disable the official VPN and mesh units
  --allow-unverified-daemons
                        install daemons whose checksum is not pinned or does not match
  --root <dir>          stage files into <dir>; never calls systemctl
  --yes                 do not ask for confirmation
  --dry-run             print what would happen and change nothing
EOF
}

die() { echo "ERROR: $*" >&2; exit 1; }
need_value() { [[ $# -ge 2 && -n "$2" ]] || die "$1 needs a value"; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --bin-dir) need_value "$@"; bin_dir="$2"; shift 2 ;;
    --bundle-dir) need_value "$@"; bundle_dir="$2"; shift 2 ;;
    --root) need_value "$@"; root="${2%/}"; shift 2 ;;
    --client-only) client_only=1; shift ;;
    --enable-services) enable_services=1; shift ;;
    --replace-stock) replace_stock=1; shift ;;
    --allow-unverified-daemons) allow_unverified=1; shift ;;
    --yes) assume_yes=1; shift ;;
    --dry-run) dry_run=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
done

[[ "$client_only" -eq 0 || "$enable_services" -eq 0 ]] || die "--client-only has no services to enable"
[[ "$replace_stock" -eq 0 || "$enable_services" -eq 1 ]] || die "--replace-stock only makes sense with --enable-services"

live=0
[[ -z "$root" ]] && live=1
if [[ "$live" -eq 1 && "$dry_run" -eq 0 ]]; then
  [[ "$(uname -s)" == "Linux" ]] || die "this script installs on Linux; on Windows use install.ps1"
  [[ "$(id -u)" -eq 0 ]] || die "run as root (sudo)"
  command -v systemctl >/dev/null 2>&1 || die "systemd is required"
fi

# Source -> destination -> mode. Same layout as packaging/deb/debian/rules.
files=(
  "$bin_dir/burrow|/usr/bin/burrow|755"
  "$bin_dir/burrow-ui|/usr/bin/burrow-ui|755"
  "$repo/LICENSE|/usr/share/doc/burrow/LICENSE|644"
)
if [[ "$client_only" -eq 0 ]]; then
  files+=(
    "$bin_dir/burrow-service|/usr/bin/burrow-service|755"
    "$bundle_dir/tailscaled|/usr/lib/burrow/tailscaled|755"
    "$bundle_dir/burrow-mullvad-daemon|/usr/lib/burrow/burrow-mullvad-daemon|755"
    "$repo/packaging/systemd/burrow-service.service|/lib/systemd/system/burrow-service.service|644"
    "$repo/packaging/systemd/burrow-vpnd.service|/lib/systemd/system/burrow-vpnd.service|644"
    "$repo/packaging/systemd/burrow-vpnd-early-boot.service|/lib/systemd/system/burrow-vpnd-early-boot.service|644"
    "$repo/packaging/systemd/burrow.sysusers|/usr/lib/sysusers.d/burrow.conf|644"
  )
  if [[ -f "$bundle_dir/relays.json" ]]; then
    files+=("$bundle_dir/relays.json|/usr/lib/burrow/relays.json|644")
  fi
fi
desktop="/usr/share/applications/burrow.desktop"
state_dir="$root/var/lib/burrow-install"
manifest="$state_dir/manifest"

# Check everything before changing anything.
missing=0
for entry in "${files[@]}"; do
  IFS='|' read -r src _ _ <<<"$entry"
  [[ -f "$src" ]] || { echo "missing: $src" >&2; missing=1; }
done
if [[ "$missing" -eq 1 ]]; then
  cat >&2 <<'EOF'
Build first (as your normal user, not root):
  cargo build --release --locked -p burrow-cli -p burrow-ui -p burrow-service
  bash scripts/ci/fetch-tailscaled.sh
  bash scripts/build-mullvad-daemon.sh
EOF
  die "required files are missing"
fi
[[ ! -e "$manifest" ]] || die "Burrow is already installed ($manifest). Run uninstall.sh first."

# Nothing that is already there is overwritten: it was not installed by this
# script, and uninstall.sh would later delete it.
occupied=0
destinations=("$desktop")
for entry in "${files[@]}"; do
  IFS='|' read -r _ dest _ <<<"$entry"
  destinations+=("$dest")
done
for dest in "${destinations[@]}"; do
  if [[ -e "$root$dest" || -L "$root$dest" ]]; then
    echo "already exists: $root$dest" >&2
    occupied=1
  fi
done
[[ "$occupied" -eq 0 ]] || die "refusing to overwrite existing files; nothing was changed"

if [[ "$live" -eq 1 ]]; then
  if command -v dpkg >/dev/null 2>&1 && dpkg -s burrow >/dev/null 2>&1; then
    die "the 'burrow' package is installed; use your package manager"
  fi
  if command -v rpm >/dev/null 2>&1 && rpm -q burrow >/dev/null 2>&1; then
    die "the 'burrow' package is installed; use your package manager"
  fi
fi

# Snapshot installer inputs into a private directory before verifying or
# copying them. The daemons are checked against the checksum manifest below;
# staging first prevents a writable build directory from swapping a verified
# binary before privileged installation.
staging_dir=""
if [[ "$dry_run" -eq 0 ]]; then
  if [[ "$live" -eq 1 ]]; then
    staging_dir="$(mktemp -d /run/burrow-install.XXXXXX)" || die "cannot create a private staging directory under /run"
  else
    staging_dir="$(mktemp -d)" || die "cannot create a private staging directory"
  fi
  trap 'rm -rf -- "$staging_dir"' EXIT
  chmod 700 "$staging_dir"
  mkdir -p -- "$staging_dir/files" "$staging_dir/bundle"
  staged_files=()
  index=0
  for entry in "${files[@]}"; do
    IFS='|' read -r src dest mode <<<"$entry"
    case "$dest" in
      /usr/lib/burrow/tailscaled) staged="$staging_dir/bundle/tailscaled" ;;
      /usr/lib/burrow/burrow-mullvad-daemon) staged="$staging_dir/bundle/burrow-mullvad-daemon" ;;
      *) staged="$staging_dir/files/$index" ;;
    esac
    cp -- "$src" "$staged" || die "cannot stage $src"
    staged_files+=("$staged|$dest|$mode")
    index=$((index + 1))
  done
  files=("${staged_files[@]}")
  bundle_dir="$staging_dir/bundle"
fi

if [[ "$client_only" -eq 0 && "$allow_unverified" -eq 0 ]]; then
  bash "$repo/scripts/ci/verify-checksums.sh" --target "$(uname -m)-unknown-linux-gnu" --dir "$bundle_dir" \
    || die "daemon checksums are not verified. Review the binaries, or pass --allow-unverified-daemons."
fi

present_stock=()
if [[ "$live" -eq 1 && "$enable_services" -eq 1 ]] && command -v systemctl >/dev/null 2>&1; then
  for unit in "${stock_units[@]}"; do
    if systemctl is-enabled --quiet "$unit" 2>/dev/null || systemctl is-active --quiet "$unit" 2>/dev/null; then
      present_stock+=("$unit")
    fi
  done
  if [[ "${#present_stock[@]}" -gt 0 && "$replace_stock" -eq 0 ]]; then
    die "the official apps are active (${present_stock[*]}). They cannot run beside Burrow; pass --replace-stock to disable them."
  fi
fi

if [[ "$enable_services" -eq 1 && "$live" -eq 1 ]]; then
  cat <<'EOF'

WARNING: --enable-services is not ready for everyday use.
  * `burrow account login` exists on Linux, but has NOT been tested on a real
    system yet; if login or daemon startup fails, services fail closed and
    block all traffic.
  * The mesh modes have not passed leak tests.
To undo: run uninstall.sh as root (works offline), then reboot.
EOF
  if [[ "$assume_yes" -eq 0 && "$dry_run" -eq 0 ]]; then
    read -r -p "Type BLOCK to enable the services anyway: " answer
    [[ "$answer" == "BLOCK" ]] || die "aborted; nothing was changed"
  fi
fi

run() {
  if [[ "$dry_run" -eq 1 ]]; then
    echo "would run: $*"
  else
    "$@"
  fi
}
# Recorded before the file is written, so a failed install can still be removed.
record() { [[ "$dry_run" -eq 1 ]] || echo "$1" >>"$manifest"; }

run mkdir -p "$state_dir"
[[ "$dry_run" -eq 1 ]] || : >"$manifest"
trap 'echo "Install did not finish. Run uninstall.sh to remove the partial install." >&2' ERR

for entry in "${files[@]}"; do
  IFS='|' read -r src dest mode <<<"$entry"
  record "$dest"
  run install -D -m "$mode" "$src" "$root$dest"
done

record "$desktop"
if [[ "$dry_run" -eq 1 ]]; then
  echo "would write: $root$desktop"
else
  mkdir -p "$root$(dirname "$desktop")"
  cat >"$root$desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Burrow
Comment=VPN and mesh control
Exec=/usr/bin/burrow-ui
Terminal=false
Categories=Network;
EOF
  chmod 644 "$root$desktop"
fi

if [[ "$live" -eq 1 && "$client_only" -eq 0 ]]; then
  if command -v systemd-sysusers >/dev/null 2>&1; then
    run systemd-sysusers /usr/lib/sysusers.d/burrow.conf
  fi
  run systemctl daemon-reload
  if [[ "$enable_services" -eq 1 ]]; then
    # Disable only (no --now): nothing stops or starts until the next boot, so
    # the current connection is not cut and there is no unprotected gap.
    for unit in "${present_stock[@]}"; do
      if systemctl is-enabled --quiet "$unit" 2>/dev/null; then
        [[ "$dry_run" -eq 1 ]] || echo "$unit" >>"$state_dir/stock-units"
        run systemctl disable "$unit"
      fi
    done
    run systemctl enable burrow-service.service
  fi
fi

trap - ERR
echo
if [[ "$dry_run" -eq 1 ]]; then
  echo "Dry run: nothing was changed."
elif [[ "$enable_services" -eq 1 && "$live" -eq 1 ]]; then
  echo "Installed and enabled. Nothing was started; Burrow takes over at the next boot."
  echo "Add operators with: usermod -aG burrow <user>"
else
  echo "Installed. No service was enabled or started, and other VPN software was not touched."
fi
