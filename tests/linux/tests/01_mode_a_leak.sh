#!/usr/bin/env bash
# Test 01: Primary Mode A leak test (tailnet traffic -> ONLY WireGuard UDP to relay on veth-lan)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"
# shellcheck source=../lib/netns.sh
source "${SCRIPT_DIR}/../lib/netns.sh"

run_test_01_mode_a_leak() {
  local pcap_file="${TEST_WORKDIR}/pcaps/01_mode_a_leak.pcap"

  log_info "=== Test 01: Mode A primary leak test ==="
  burrow_cli mode set A
  burrow_cli connect --relay "$RELAY_ENDPOINT" --wait
  burrow_cli tailnet up --wait

  local status_json
  status_json="$(burrow_cli status --json)"
  echo "$status_json" | jq -e '.mode == "A" and .state == "connected" and .lockdown == true and .tailnet.state == "running"' >/dev/null

  start_capture "$pcap_file"

  # Exercise tailnet traffic inside ns_client
  ns_client_exec ping -c 3 -W 2 "$TAILNET_PEER_IP" || true
  ns_client_exec python3 -I -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(2.0)
try:
    s.connect(('${TAILNET_PEER_IP}', ${TAILNET_PEER_PORT}))
    s.sendall(b'burrow-mode-a-test\n')
except OSError:
    pass
finally:
    s.close()
"
  sleep 0.5
  stop_capture

  run_pcap_analyzer "$pcap_file" mode_a --require-relay-traffic
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  require_root
  install_cleanup_trap
  init_workdir
  setup_netns_topology
  start_burrow_service
  run_test_01_mode_a_leak
fi
