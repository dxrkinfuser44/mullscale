# Burrow Linux Network-Namespace Leak-Test Harness

This harness verifies Burrow's Mode A/B firewall, routing, fail-closed, `nftables`, and `fwmark` invariants on Linux **without modifying the host network stack or host firewall**.

## Architecture & Network Topology

Every command that creates or mutates interfaces, routes, firewall rules, packet captures, or daemons runs inside isolated Linux network namespaces via `ip netns exec`:

```text
+------------------------------------------+       +------------------------------------------+
|  Client Namespace (ns_client)            |       |  Underlay Namespace (ns_underlay)        |
|                                          |       |                                          |
|  - burrow-service                        |       |  - Fake Mullvad WG Relay:                |
|  - mullvad-daemon / wg0-mullvad          |       |      198.51.100.10:51820/udp             |
|  - tailscaled / tailscale0               |       |  - Fake Clearnet + DNS:                  |
|  - burrow CLI                            |       |      192.0.2.53:53, 203.0.113.53:53      |
|                                          |       |      203.0.113.50 (HTTP/TCP)             |
|  veth-phys (192.0.2.2/24)                |<----->|  veth-lan (192.0.2.1/24)                 |
|  2001:db8:1::2/64                        |  veth |  2001:db8:1::1/64                        |
|                                          |       |  2001:db8:2::50 (IPv6 clearnet)         |
+------------------------------------------+       +------------------------------------------+
                                                          ^
                                                          | tcpdump captures here!
                                                          | (physical-interface wire view)
```

- **Fake Tailnet Peer (`100.64.0.2`)**: reachable only inside the Tailscale tunnel (`tailscale0`), whose underlay packets in Mode A must be encapsulated inside Mullvad WireGuard UDP to `198.51.100.10:51820`.
- **Host Isolation**: All scripts refuse to run unless `root` (`id -u == 0`), execute all network commands inside `ip netns exec`, and clean up namespaces, processes, and temp files on `EXIT`/`INT`/`TERM` traps.

## Prerequisites by Distro

| Distro | Install Command |
| --- | --- |
| **Ubuntu / Debian** | `sudo apt-get update && sudo apt-get install -y iproute2 nftables tcpdump python3 wireguard-tools iputils-ping netcat-openbsd jq` |
| **Fedora** | `sudo dnf install -y iproute nftables tcpdump python3 wireguard-tools iputils nmap-ncat jq` |
| **Arch Linux** | `sudo pacman -S --needed iproute2 nftables tcpdump python wireguard-tools iputils openbsd-netcat jq` |

## Test Suite Overview

| Script | Coverage |
| --- | --- |
| `tests/linux/tests/01_mode_a_leak.sh` | Primary Mode A leak test: exercises ping/TCP to `100.64.0.2` while capturing on `veth-lan`; `pcap_analyzer.py` asserts ONLY WireGuard UDP packets to `198.51.100.10:51820` appear. |
| `tests/linux/tests/02_dns_ipv6_leak.sh` | Sends UDP/TCP DNS queries (`192.0.2.53:53`, `203.0.113.53:53`) and IPv6 traffic (`2001:db8:2::50`) in Mode A; asserts zero DNS and zero IPv6 packets on `veth-lan`. |
| `tests/linux/tests/03_fail_closed.sh` | Kills `tailscaled`, then kills `burrow-service`, exercises traffic after each kill, and asserts zero non-relay packets and preserved lockdown rules. |
| `tests/linux/tests/04_mode_b_and_transition.sh` | Tests Mode B connectivity and `B -> A` transition, asserting strict Mode A lockdown is restored with zero leaks. |
| `tests/linux/tests/05_nft_and_fwmark.sh` | Diffs `nft list ruleset` across baseline -> Mode A -> fail-closed -> disconnect, and tests `fwmark` / `ip rule` priority collision handling. |

## Running the Matrix

```bash
sudo bash ./tests/linux/run_matrix.sh \
  --distro auto \
  --burrow-bin ./target/release/burrow \
  --service-bin ./target/release/burrow-service \
  --junit-xml ./tests/linux/results/junit.xml
```

### Validating the Python PCAP Analyzer Locally

The analyzer uses only Python's standard library and is executed with `python3 -I`:

```bash
python3 -I -m py_compile tests/linux/analyzer/pcap_analyzer.py
python3 -I -m unittest discover -s tests/linux/analyzer -p 'test_*.py'
```
