#!/usr/bin/env bash
# Burrow Linux netns leak-test matrix runner (Ubuntu/Debian/Fedora/Arch) with JUnit XML output.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# shellcheck source=lib/distro.sh
source "${ROOT_DIR}/lib/distro.sh"
# shellcheck source=lib/common.sh
source "${ROOT_DIR}/lib/common.sh"
# shellcheck source=lib/netns.sh
source "${ROOT_DIR}/lib/netns.sh"

REQUESTED_DISTRO="auto"
JUNIT_XML="${ROOT_DIR}/results/junit.xml"
CHECK_PREREQS_ONLY=0

usage() {
  cat <<'EOF'
Usage: sudo bash ./tests/linux/run_matrix.sh [OPTIONS]

Options:
  --distro <auto|ubuntu|debian|fedora|arch>  Distro profile (default: auto)
  --junit-xml <PATH>                         Output JUnit XML path
  --burrow-bin <PATH>                        Path to burrow CLI binary
  --service-bin <PATH>                       Path to burrow-service binary
  --mullvad-bin <PATH>                       Path to patched mullvad-daemon binary
  --tailscaled-bin <PATH>                    Path to tailscaled binary
  --check-prereqs-only                       Check distro & prerequisites and exit
  -h, --help                                 Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --distro)
      REQUESTED_DISTRO="$2"
      shift 2
      ;;
    --junit-xml)
      JUNIT_XML="$2"
      shift 2
      ;;
    --burrow-bin)
      BURROW_BIN="$2"
      shift 2
      ;;
    --service-bin)
      SERVICE_BIN="$2"
      shift 2
      ;;
    --mullvad-bin)
      MULLVAD_BIN="$2"
      shift 2
      ;;
    --tailscaled-bin)
      TAILSCALED_BIN="$2"
      shift 2
      ;;
    --check-prereqs-only)
      CHECK_PREREQS_ONLY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

DISTRO="$(detect_distro "$REQUESTED_DISTRO")"
log_info "Detected/selected distro: $DISTRO"
check_prerequisites "$DISTRO"

if [[ "$CHECK_PREREQS_ONLY" -eq 1 ]]; then
  log_info "All prerequisites present for distro '$DISTRO'."
  exit 0
fi

require_root
install_cleanup_trap
init_workdir
setup_netns_topology
start_burrow_service

# Source test modules
# shellcheck source=tests/01_mode_a_leak.sh
source "${ROOT_DIR}/tests/01_mode_a_leak.sh"
# shellcheck source=tests/02_dns_ipv6_leak.sh
source "${ROOT_DIR}/tests/02_dns_ipv6_leak.sh"
# shellcheck source=tests/03_fail_closed.sh
source "${ROOT_DIR}/tests/03_fail_closed.sh"
# shellcheck source=tests/04_mode_b_and_transition.sh
source "${ROOT_DIR}/tests/04_mode_b_and_transition.sh"
# shellcheck source=tests/05_nft_and_fwmark.sh
source "${ROOT_DIR}/tests/05_nft_and_fwmark.sh"

run_case() {
  local name="$1"
  local fn="$2"
  local log_file="${TEST_WORKDIR}/logs/${name}.log"
  local start_ts end_ts dur rc

  start_ts="$(date +%s)"
  set +e
  "$fn" >"$log_file" 2>&1
  rc=$?
  set -e
  end_ts="$(date +%s)"
  dur="$((end_ts - start_ts))"

  cat "$log_file"
  if [[ "$rc" -eq 0 ]]; then
    junit_record "${name}[${DISTRO}]" "pass" "$dur"
  else
    junit_record "${name}[${DISTRO}]" "fail" "$dur" "Test exited with code $rc" "$(tail -n 60 "$log_file" || true)"
  fi
}

run_case "01_mode_a_leak" run_test_01_mode_a_leak
run_case "02_dns_ipv6_leak" run_test_02_dns_ipv6_leak
run_case "03_fail_closed" run_test_03_fail_closed
run_case "04_mode_b_and_transition" run_test_04_mode_b_and_transition
run_case "05_nft_and_fwmark" run_test_05_nft_and_fwmark

junit_write "$JUNIT_XML" "burrow-linux-leak-${DISTRO}"
log_info "JUnit XML written to: $JUNIT_XML (total=${JUNIT_TOTAL}, failures=${JUNIT_FAILURES}, skipped=${JUNIT_SKIPPED})"

if [[ "$JUNIT_FAILURES" -gt 0 ]]; then
  exit 1
fi
exit 0
