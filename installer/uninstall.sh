#!/usr/bin/env bash
# Removes a Burrow install made by install.sh, and re-enables any official
# units that install.sh disabled. Needs no network.
set -euo pipefail

root=""
purge=0
assume_yes=0
dry_run=0
burrow_units=(burrow-service.service burrow-vpnd.service burrow-vpnd-early-boot.service)
data_dirs=(/var/lib/burrow /var/log/burrow /etc/burrow-vpnd /var/cache/burrow-vpnd /var/log/burrow-vpnd)

usage() {
  cat <<'EOF'
Usage: uninstall.sh [options]

  --purge        also delete Burrow's settings, state and logs
  --root <dir>   remove a staged install from <dir>; never calls systemctl
  --yes          do not ask for confirmation
  --dry-run      print what would happen and change nothing
EOF
}
die() { echo "ERROR: $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --purge) purge=1; shift ;;
    --root) [[ $# -ge 2 && -n "$2" ]] || die "--root needs a value"; root="${2%/}"; shift 2 ;;
    --yes) assume_yes=1; shift ;;
    --dry-run) dry_run=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
done

live=0
[[ -z "$root" ]] && live=1
if [[ "$live" -eq 1 && "$dry_run" -eq 0 ]]; then
  [[ "$(uname -s)" == "Linux" ]] || die "this script is for Linux; on Windows use uninstall.ps1"
  [[ "$(id -u)" -eq 0 ]] || die "run as root (sudo)"
fi

state_dir="$root/var/lib/burrow-install"
manifest="$state_dir/manifest"
[[ -f "$manifest" ]] || die "no install record at $manifest (package installs: use your package manager)"

# Only paths install.sh can create may be removed, whatever the record says.
allowed() {
  case "$1" in
    *..*) return 1 ;;
    /usr/bin/burrow|/usr/bin/burrow-ui|/usr/bin/burrow-service) return 0 ;;
    /usr/lib/burrow/tailscaled|/usr/lib/burrow/burrow-mullvad-daemon|/usr/lib/burrow/relays.json) return 0 ;;
    /lib/systemd/system/burrow-service.service) return 0 ;;
    /lib/systemd/system/burrow-vpnd.service) return 0 ;;
    /lib/systemd/system/burrow-vpnd-early-boot.service) return 0 ;;
    /usr/lib/sysusers.d/burrow.conf|/usr/share/applications/burrow.desktop) return 0 ;;
    /usr/share/doc/burrow/LICENSE) return 0 ;;
    *) return 1 ;;
  esac
}

if [[ "$assume_yes" -eq 0 && "$dry_run" -eq 0 ]]; then
  echo "This removes Burrow. If it is connected, protection ends."
  [[ "$purge" -eq 0 ]] || echo "--purge also deletes the saved VPN device and mesh identity. Remove the device from your VPN account first, or its slot stays used."
  read -r -p "Continue? [y/N] " answer
  [[ "$answer" == [yY] ]] || die "aborted; nothing was changed"
fi

run() {
  if [[ "$dry_run" -eq 1 ]]; then
    echo "would run: $*"
  else
    "$@"
  fi
}

if [[ "$live" -eq 1 ]] && command -v systemctl >/dev/null 2>&1; then
  # Service first, so nothing re-drives the daemon while it stops.
  for unit in "${burrow_units[@]}"; do
    run systemctl disable --now "$unit" 2>/dev/null || true
  done
fi

while IFS= read -r path || [[ -n "$path" ]]; do
  [[ -n "$path" ]] || continue
  if allowed "$path"; then
    run rm -f -- "$root$path"
  else
    echo "skipping unexpected entry in install record: $path" >&2
  fi
done <"$manifest"
run rmdir --ignore-fail-on-non-empty "$root/usr/lib/burrow" "$root/usr/share/doc/burrow" 2>/dev/null || true

if [[ "$live" -eq 1 ]] && command -v systemctl >/dev/null 2>&1; then
  run systemctl daemon-reload
  # The daemon leaves its blocking firewall behind when it stops; without the
  # daemon nothing would ever lift it, so remove Burrow's own table.
  if command -v nft >/dev/null 2>&1 && nft list table inet burrow_vpnd >/dev/null 2>&1; then
    run nft delete table inet burrow_vpnd || echo "could not remove the firewall table; reboot to restore the network" >&2
  fi
  if [[ -f "$state_dir/stock-units" ]]; then
    while IFS= read -r unit; do
      case "$unit" in
        mullvad-early-boot-blocking.service|mullvad-daemon.service|tailscaled.service)
          run systemctl enable "$unit" || echo "could not re-enable $unit; do it by hand" >&2 ;;
      esac
    done <"$state_dir/stock-units"
  fi
fi

if [[ "$purge" -eq 1 ]]; then
  for dir in "${data_dirs[@]}"; do
    run rm -rf -- "$root$dir"
  done
fi
run rm -rf -- "$state_dir"

echo
if [[ "$dry_run" -eq 1 ]]; then
  echo "Dry run: nothing was changed."
else
  echo "Burrow was removed."
  [[ "$purge" -eq 1 ]] || echo "Settings and state were kept: ${data_dirs[*]}"
  [[ "$live" -eq 0 ]] || echo "Reboot to clear leftover routing rules and to start re-enabled services."
  echo "The 'burrow' group was left in place (groupdel burrow to remove it)."
fi
