#!/usr/bin/env bash
# Test 03: Fail-closed checks (kill tailscaled, kill burrow-service -> zero non-relay packets)

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"
# shellcheck source=../lib/netns.sh
source "${SCRIPT_DIR}/../lib/netns.sh"

exercise_leak_probes() {
  ns_client_exec ping -c 2 -W 1 "$CLEARNET_IPV4" >/dev/null 2>&1 || true
  ns_client_exec ping -c 2 -W 1 "$TAILNET_PEER_IP" >/dev/null 2>&1 || true
  ns_client_exec ping -6 -c 2 -W 1 "$CLEARNET_IPV6" >/dev/null 2>&1 || true
  ns_client_exec python3 -I -c "
import socket
for ip, port in [('${DNS_CLEARNET_IP}', 53), ('${CLEARNET_IPV4}', 80)]:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.5)
    try:
        s.sendto(b'fail-closed-probe', (ip, port))
    except OSError:
        pass
    finally:
        s.close()
"
}

run_test_03_fail_closed() {
  local pcap_ts="${TEST_WORKDIR}/pcaps/03_fail_closed_kill_tailscaled.pcap"
  local pcap_svc="${TEST_WORKDIR}/pcaps/03_fail_closed_kill_service.pcap"

  log_info "=== Test 03: Fail-closed checks ==="
  burrow_cli mode set A
  burrow_cli connect --relay "$RELAY_ENDPOINT" --wait
  burrow_cli tailnet up --wait

  # Phase A: Kill tailscaled inside ns_client
  log_info "Killing tailscaled inside $NS_CLIENT"
  local ts_pids
  ts_pids="$(ip netns pids "$NS_CLIENT" | xargs -r ps -o pid=,comm= -p 2>/dev/null | awk '$2 ~ /tailscaled/ {print $1}' || true)"
  if [[ -n "$ts_pids" ]]; then
    kill -KILL $ts_pids 2>/dev/null || true
  fi
  sleep 1

  # Verify lockdown remains active
  local status_json
  status_json="$(burrow_cli status --json || true)"
  if [[ -n "$status_json" ]]; then
    echo "$status_json" | jq -e '.lockdown == true' >/dev/null
  fi

  start_capture "$pcap_ts"
  exercise_leak_probes
  sleep 0.5
  stop_capture
  run_pcap_analyzer "$pcap_ts" fail_closed

  # Phase B: Kill burrow-service (SIGKILL)
  log_info "Killing burrow-service (SIGKILL)"
  stop_burrow_service KILL
  sleep 0.5

  start_capture "$pcap_svc"
  exercise_leak_probes
  sleep 0.5
  stop_capture
  run_pcap_analyzer "$pcap_svc" fail_closed

  # Restart service for any subsequent tests
  start_burrow_service
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  require_root
  install_cleanup_trap
  init_workdir
  setup_netns_topology
  start_burrow_service
  run_test_03_fail_closed
fi
