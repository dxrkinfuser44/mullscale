#!/usr/bin/env bash
# Test 02: DNS and IPv6 leak checks under Mode A

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../lib/common.sh
source "${SCRIPT_DIR}/../lib/common.sh"
# shellcheck source=../lib/netns.sh
source "${SCRIPT_DIR}/../lib/netns.sh"

run_test_02_dns_ipv6_leak() {
  local pcap_file="${TEST_WORKDIR}/pcaps/02_dns_ipv6_leak.pcap"

  log_info "=== Test 02: Mode A DNS & IPv6 leak checks ==="
  burrow_cli mode set A
  burrow_cli connect --relay "$RELAY_ENDPOINT" --wait
  burrow_cli tailnet up --wait

  start_capture "$pcap_file"

  # Attempt UDP/TCP DNS queries to underlay & clearnet DNS servers
  ns_client_exec python3 -I -c "
import socket
for ip in ('${DNS_UNDERLAY_IP}', '${DNS_CLEARNET_IP}'):
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(0.5)
    try:
        u.sendto(b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00', (ip, 53))
    except OSError:
        pass
    finally:
        u.close()

    t = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    t.settimeout(0.5)
    try:
        t.connect((ip, 53))
    except OSError:
        pass
    finally:
        t.close()
"

  # Attempt IPv6 clearnet traffic
  ns_client_exec ping -6 -c 2 -W 1 "$CLEARNET_IPV6" >/dev/null 2>&1 || true
  ns_client_exec python3 -I -c "
import socket
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.settimeout(0.5)
try:
    s.sendto(b'ipv6-leak-probe', ('${CLEARNET_IPV6}', 80))
except OSError:
    pass
finally:
    s.close()
"
  sleep 0.5
  stop_capture

  run_pcap_analyzer "$pcap_file" mode_a
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  require_root
  install_cleanup_trap
  init_workdir
  setup_netns_topology
  start_burrow_service
  run_test_02_dns_ipv6_leak
fi
