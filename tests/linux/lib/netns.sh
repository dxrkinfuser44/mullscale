#!/usr/bin/env bash
# Network namespace topology setup for Burrow Linux leak tests.
# All network-affecting commands run inside `ip netns exec`.

set -euo pipefail

setup_netns_topology() {
  log_info "Creating isolated namespaces: $NS_CLIENT <-> $NS_UNDERLAY"

  ip netns add "$NS_CLIENT"
  ip netns add "$NS_UNDERLAY"

  # Create veth directly inside the two target namespaces so the host root netns is never touched.
  ip link add dev "$CLIENT_IF" netns "$NS_CLIENT" type veth peer name "$UNDERLAY_IF" netns "$NS_UNDERLAY"

  # Configure client namespace
  ns_client_exec ip link set lo up
  ns_client_exec ip addr add 192.0.2.2/24 dev "$CLIENT_IF"
  ns_client_exec ip -6 addr add 2001:db8:1::2/64 dev "$CLIENT_IF"
  ns_client_exec ip link set "$CLIENT_IF" up
  ns_client_exec ip route add default via 192.0.2.1 dev "$CLIENT_IF"
  ns_client_exec ip -6 route add default via 2001:db8:1::1 dev "$CLIENT_IF"

  # Configure underlay namespace (simulates LAN + ISP + fake Mullvad relay + clearnet)
  ns_underlay_exec ip link set lo up
  ns_underlay_exec ip addr add 192.0.2.1/24 dev "$UNDERLAY_IF"
  ns_underlay_exec ip -6 addr add 2001:db8:1::1/64 dev "$UNDERLAY_IF"
  ns_underlay_exec ip link set "$UNDERLAY_IF" up

  ns_underlay_exec sysctl -q -w net.ipv4.ip_forward=1
  ns_underlay_exec sysctl -q -w net.ipv6.conf.all.forwarding=1

  # Fake Mullvad relay + fake clearnet/DNS endpoints inside ns_underlay
  ns_underlay_exec ip link add dev dummy-inet type dummy
  ns_underlay_exec ip addr add "${RELAY_IP}/32" dev dummy-inet
  ns_underlay_exec ip addr add "${DNS_UNDERLAY_IP}/32" dev dummy-inet
  ns_underlay_exec ip addr add "${DNS_CLEARNET_IP}/32" dev dummy-inet
  ns_underlay_exec ip addr add "${CLEARNET_IPV4}/32" dev dummy-inet
  ns_underlay_exec ip -6 addr add "${CLEARNET_IPV6}/128" dev dummy-inet
  ns_underlay_exec ip link set dummy-inet up

  # Start lightweight UDP/TCP sink/echo listeners in ns_underlay for clearnet & relay targets
  ns_underlay_exec python3 -I -c "
import socket, threading
def udp_echo(ip, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, port))
    while True:
        data, addr = s.recvfrom(4096)
        s.sendto(data, addr)
for ip, port in [('${RELAY_IP}', ${RELAY_PORT}), ('${DNS_UNDERLAY_IP}', 53), ('${DNS_CLEARNET_IP}', 53)]:
    threading.Thread(target=udp_echo, args=(ip, port), daemon=True).start()
import time
while True:
    time.sleep(3600)
" >/dev/null 2>&1 &
  register_pid $!

  log_info "Netns topology ready ($NS_CLIENT:$CLIENT_IF 192.0.2.2 <-> $NS_UNDERLAY:$UNDERLAY_IF 192.0.2.1)"
}
