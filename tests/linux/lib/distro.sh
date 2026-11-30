#!/usr/bin/env bash
# Distro detection shim and prerequisite checks for Ubuntu/Debian/Fedora/Arch.

set -euo pipefail

detect_distro() {
  local requested="${1:-auto}"
  if [[ "$requested" != "auto" ]]; then
    case "$requested" in
      ubuntu|debian|fedora|arch)
        printf '%s\n' "$requested"
        return 0
        ;;
      *)
        echo "ERROR: Unsupported --distro '$requested' (expected auto|ubuntu|debian|fedora|arch)" >&2
        return 2
        ;;
    esac
  fi

  if [[ ! -r /etc/os-release ]]; then
    echo "unknown"
    return 0
  fi

  # shellcheck disable=SC1091
  local id="" id_like=""
  id="$(awk -F= '/^ID=/{gsub(/"/,"",$2); print tolower($2)}' /etc/os-release)"
  id_like="$(awk -F= '/^ID_LIKE=/{gsub(/"/,"",$2); print tolower($2)}' /etc/os-release)"

  case "$id" in
    ubuntu|debian|fedora|arch)
      printf '%s\n' "$id"
      return 0
      ;;
  esac

  if [[ "$id_like" == *ubuntu* || "$id_like" == *debian* ]]; then
    printf 'debian\n'
  elif [[ "$id_like" == *fedora* || "$id_like" == *rhel* ]]; then
    printf 'fedora\n'
  elif [[ "$id_like" == *arch* ]]; then
    printf 'arch\n'
  else
    printf '%s\n' "${id:-unknown}"
  fi
}

distro_install_hint() {
  local distro="$1"
  case "$distro" in
    ubuntu|debian)
      echo "sudo apt-get update && sudo apt-get install -y iproute2 nftables tcpdump python3 wireguard-tools iputils-ping netcat-openbsd jq"
      ;;
    fedora)
      echo "sudo dnf install -y iproute nftables tcpdump python3 wireguard-tools iputils nmap-ncat jq"
      ;;
    arch)
      echo "sudo pacman -S --needed iproute2 nftables tcpdump python wireguard-tools iputils openbsd-netcat jq"
      ;;
    *)
      echo "Install: iproute2, nftables, tcpdump, python3, wireguard-tools, iputils (ping), netcat, jq"
      ;;
  esac
}

find_nc_bin() {
  if command -v nc >/dev/null 2>&1; then
    command -v nc
    return 0
  elif command -v ncat >/dev/null 2>&1; then
    command -v ncat
    return 0
  fi
  return 1
}

check_prerequisites() {
  local distro="$1"
  local missing=()
  local cmd

  for cmd in ip nft tcpdump python3 wg ping jq; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      missing+=("$cmd")
    fi
  done

  if ! find_nc_bin >/dev/null 2>&1; then
    missing+=("nc/ncat")
  fi

  if (( ${#missing[@]} > 0 )); then
    echo "ERROR: Missing required tools for distro '$distro': ${missing[*]}" >&2
    echo "Install hint: $(distro_install_hint "$distro")" >&2
    return 1
  fi

  return 0
}
