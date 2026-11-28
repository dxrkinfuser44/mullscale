#!/usr/bin/env bash
# Test 04: Mode B test and Mode B -> Mode A transition leak test

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"
# shellcheck source=../lib/netns.sh
source "${SCRIPT_DIR}/../lib/netns.sh"

run_test_04_mode_b_and_transition() {
  local pcap_b="${TEST_WORKDIR}/pcaps/04_mode_b.pcap"
  local pcap_ba="${TEST_WORKDIR}/pcaps/04_mode_b_to_a.pcap"

  log_info "=== Test 04: Mode B & Mode B -> Mode A transition ==="
  burrow_cli mode set B
  burrow_cli connect --relay "$RELAY_ENDPOINT" --wait
  burrow_cli tailnet up --wait

  burrow_cli status --json | jq -e '.mode == "B" and .state == "connected" and .tailnet.state == "running"' >/dev/null

  start_capture "$pcap_b"
  ns_client_exec ping -c 2 -W 2 "$TAILNET_PEER_IP" || true
  sleep 0.5
  stop_capture
  run_pcap_analyzer "$pcap_b" mode_b

  # Transition B -> A must enforce Mode A lockdown before returning
  log_info "Transitioning Mode B -> Mode A"
  burrow_cli mode set A
  burrow_cli status --json | jq -e '.mode == "A" and .lockdown == true' >/dev/null

  start_capture "$pcap_ba"
  ns_client_exec ping -c 2 -W 2 "$TAILNET_PEER_IP" || true
  ns_client_exec ping -c 2 -W 1 "$CLEARNET_IPV4" >/dev/null 2>&1 || true
  ns_client_exec ping -6 -c 2 -W 1 "$CLEARNET_IPV6" >/dev/null 2>&1 || true
  sleep 0.5
  stop_capture
  run_pcap_analyzer "$pcap_ba" mode_a
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  require_root
  install_cleanup_trap
  init_workdir
  setup_netns_topology
  start_burrow_service
  run_test_04_mode_b_and_transition
fi
