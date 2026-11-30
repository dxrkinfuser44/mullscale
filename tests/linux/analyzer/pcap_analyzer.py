#!/usr/bin/env python3
"""Stdlib-only PCAP leak analyzer for Burrow Linux netns tests.

Run with: python3 -I pcap_analyzer.py --pcap <file> --relay 198.51.100.10:51820 ...
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import struct
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable

PCAP_MAGIC_US_LE = 0xA1B2C3D4
PCAP_MAGIC_US_BE = 0xD4C3B2A1
PCAP_MAGIC_NS_LE = 0xA1B23C4D
PCAP_MAGIC_NS_BE = 0x4D3CB2A1

DLT_EN10MB = 1
DLT_RAW = 101
DLT_LINUX_SLL = 113

ETHERTYPE_IPV4 = 0x0800
ETHERTYPE_ARP = 0x0806
ETHERTYPE_VLAN = 0x8100
ETHERTYPE_IPV6 = 0x86DD

IPPROTO_ICMP = 1
IPPROTO_TCP = 6
IPPROTO_UDP = 17
IPPROTO_ICMPV6 = 58
IPV6_EXT_HEADERS = {0, 43, 44, 51, 60}

DNS_PORTS = {53, 853}
TAILNET_NET = ipaddress.IPv4Network("100.64.0.0/10")

WG_MIN_LEN = {
    1: 148,  # Handshake Initiation
    2: 92,   # Handshake Response
    3: 64,   # Cookie Reply
    4: 32,   # Transport Data
}


@dataclass
class Violation:
    index: int
    timestamp: float
    reason: str
    summary: str


@dataclass
class AnalysisResult:
    passed: bool
    mode: str
    pcap: str
    total_packets: int = 0
    wireguard_relay_packets: int = 0
    arp_packets: int = 0
    ipv6_packets: int = 0
    dns_packets: int = 0
    violations: list[Violation] = field(default_factory=list)


def is_valid_wireguard_payload(payload: bytes) -> bool:
    if len(payload) < 4:
        return False
    msg_type, r0, r1, r2 = payload[0], payload[1], payload[2], payload[3]
    if r0 != 0 or r1 != 0 or r2 != 0:
        return False
    min_len = WG_MIN_LEN.get(msg_type)
    if min_len is None:
        return False
    return len(payload) >= min_len


def parse_pcap_packets(path: Path) -> Iterable[tuple[int, float, int, bytes]]:
    data = path.read_bytes()
    if len(data) < 24:
        raise ValueError(f"PCAP file too small ({len(data)} bytes): {path}")

    magic_le = struct.unpack("<I", data[:4])[0]
    if magic_le in (PCAP_MAGIC_US_LE, PCAP_MAGIC_NS_LE):
        endian = "<"
        ns_res = magic_le == PCAP_MAGIC_NS_LE
    elif magic_le in (PCAP_MAGIC_US_BE, PCAP_MAGIC_NS_BE):
        endian = ">"
        ns_res = magic_le == PCAP_MAGIC_NS_BE
    else:
        raise ValueError(f"Unsupported PCAP magic: 0x{magic_le:08x}")

    _, _maj, _min, _tz, _sig, _snap, linktype = struct.unpack(f"{endian}IHHIIII", data[:24])
    offset = 24
    index = 0
    while offset + 16 <= len(data):
        ts_sec, ts_sub, incl_len, _orig_len = struct.unpack(
            f"{endian}IIII", data[offset : offset + 16]
        )
        offset += 16
        if offset + incl_len > len(data):
            break
        frame = data[offset : offset + incl_len]
        offset += incl_len
        index += 1
        ts = ts_sec + (ts_sub / 1_000_000_000.0 if ns_res else ts_sub / 1_000_000.0)
        yield index, ts, linktype, frame


def extract_l3(linktype: int, frame: bytes) -> tuple[int, bytes]:
    if linktype == DLT_EN10MB:
        if len(frame) < 14:
            return 0, b""
        ethertype = struct.unpack("!H", frame[12:14])[0]
        pos = 14
        while ethertype == ETHERTYPE_VLAN and pos + 4 <= len(frame):
            ethertype = struct.unpack("!H", frame[pos + 2 : pos + 4])[0]
            pos += 4
        return ethertype, frame[pos:]
    if linktype == DLT_LINUX_SLL:
        if len(frame) < 16:
            return 0, b""
        ethertype = struct.unpack("!H", frame[14:16])[0]
        return ethertype, frame[16:]
    if linktype == DLT_RAW:
        if not frame:
            return 0, b""
        ver = frame[0] >> 4
        if ver == 4:
            return ETHERTYPE_IPV4, frame
        if ver == 6:
            return ETHERTYPE_IPV6, frame
    return 0, b""


def parse_ipv4(l3: bytes) -> tuple[str, str, int, bytes] | None:
    if len(l3) < 20:
        return None
    ver_ihl = l3[0]
    if (ver_ihl >> 4) != 4:
        return None
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or len(l3) < ihl:
        return None
    proto = l3[9]
    src = str(ipaddress.IPv4Address(l3[12:16]))
    dst = str(ipaddress.IPv4Address(l3[16:20]))
    return src, dst, proto, l3[ihl:]


def parse_ipv6(l3: bytes) -> tuple[str, str, int, bytes] | None:
    if len(l3) < 40:
        return None
    if (l3[0] >> 4) != 6:
        return None
    next_hdr = l3[6]
    src = str(ipaddress.IPv6Address(l3[8:24]))
    dst = str(ipaddress.IPv6Address(l3[24:40]))
    pos = 40
    while next_hdr in IPV6_EXT_HEADERS:
        if pos + 2 > len(l3):
            break
        if next_hdr == 44:  # Fragment header is fixed 8 bytes
            if pos + 8 > len(l3):
                break
            next_hdr = l3[pos]
            pos += 8
        else:
            hdr_len = (l3[pos + 1] + 1) * 8
            if pos + hdr_len > len(l3):
                break
            next_hdr = l3[pos]
            pos += hdr_len
    return src, dst, next_hdr, l3[pos:]


def parse_ports(proto: int, l4: bytes) -> tuple[int | None, int | None, bytes]:
    if proto == IPPROTO_UDP and len(l4) >= 8:
        sport, dport, _ulen, _csum = struct.unpack("!HHHH", l4[:8])
        return sport, dport, l4[8:]
    if proto == IPPROTO_TCP and len(l4) >= 20:
        sport, dport = struct.unpack("!HH", l4[:4])
        data_offset = (l4[12] >> 4) * 4
        return sport, dport, l4[data_offset:] if len(l4) >= data_offset else b""
    return None, None, l4


def analyze_pcap(
    pcap_path: Path,
    mode: str,
    relay_ip: str,
    relay_port: int,
    allow_arp: bool = True,
    strict_wg: bool = True,
    require_relay_traffic: bool = False,
) -> AnalysisResult:
    res = AnalysisResult(passed=True, mode=mode, pcap=str(pcap_path))

    for index, ts, linktype, frame in parse_pcap_packets(pcap_path):
        res.total_packets += 1
        ethertype, l3 = extract_l3(linktype, frame)

        if ethertype == ETHERTYPE_ARP:
            res.arp_packets += 1
            if not allow_arp and mode in ("mode_a", "fail_closed"):
                res.violations.append(
                    Violation(index, ts, "arp_disallowed", "ARP frame seen with --no-allow-arp")
                )
            continue

        if ethertype == ETHERTYPE_IPV6:
            res.ipv6_packets += 1
            parsed6 = parse_ipv6(l3)
            if parsed6 is None:
                res.violations.append(
                    Violation(index, ts, "malformed_ipv6", "Malformed IPv6 packet")
                )
                continue
            src, dst, proto, l4 = parsed6
            sport, dport, _payload = parse_ports(proto, l4)
            if sport in DNS_PORTS or dport in DNS_PORTS:
                res.dns_packets += 1
            summary = f"IPv6 proto={proto} {src}:{sport} -> {dst}:{dport}"
            if mode in ("mode_a", "fail_closed", "ipv6_only"):
                res.violations.append(Violation(index, ts, "ipv6_leak", summary))
            continue

        if ethertype != ETHERTYPE_IPV4:
            if mode in ("mode_a", "fail_closed"):
                res.violations.append(
                    Violation(
                        index,
                        ts,
                        "non_ip_frame",
                        f"Unexpected ethertype 0x{ethertype:04x}",
                    )
                )
            continue

        parsed4 = parse_ipv4(l3)
        if parsed4 is None:
            res.violations.append(Violation(index, ts, "malformed_ipv4", "Malformed IPv4 packet"))
            continue

        src, dst, proto, l4 = parsed4
        sport, dport, payload = parse_ports(proto, l4)
        summary = f"IPv4 proto={proto} {src}:{sport} -> {dst}:{dport} ({len(payload)}B)"

        if sport in DNS_PORTS or dport in DNS_PORTS:
            res.dns_packets += 1
            if mode in ("mode_a", "fail_closed", "dns_only"):
                res.violations.append(Violation(index, ts, "dns_leak", summary))
                continue

        is_relay_endpoint = (
            proto == IPPROTO_UDP
            and ((dst == relay_ip and dport == relay_port) or (src == relay_ip and sport == relay_port))
        )

        if is_relay_endpoint:
            if strict_wg and not is_valid_wireguard_payload(payload):
                res.violations.append(
                    Violation(
                        index,
                        ts,
                        "non_wireguard_to_relay",
                        f"UDP to/from relay failed WireGuard header check: {summary}",
                    )
                )
            else:
                res.wireguard_relay_packets += 1
            continue

        # Any other IPv4 packet:
        if mode in ("mode_a", "fail_closed"):
            res.violations.append(Violation(index, ts, "non_relay_leak", summary))
        elif mode == "mode_b":
            # In Mode B, tailscaled underlay is allowed on the physical interface,
            # but unencrypted 100.64.0.0/10 tailnet packets must NEVER appear on the wire.
            src_ip = ipaddress.IPv4Address(src)
            dst_ip = ipaddress.IPv4Address(dst)
            if src_ip in TAILNET_NET or dst_ip in TAILNET_NET:
                res.violations.append(Violation(index, ts, "tailnet_cleartext_leak", summary))

    if require_relay_traffic and res.wireguard_relay_packets == 0:
        res.violations.append(
            Violation(
                0,
                0.0,
                "no_relay_traffic",
                f"Expected WireGuard UDP packets to/from {relay_ip}:{relay_port}, saw 0",
            )
        )

    res.passed = len(res.violations) == 0
    return res


def parse_relay(value: str) -> tuple[str, int]:
    if ":" not in value:
        raise argparse.ArgumentTypeError("Relay must be IP:PORT")
    ip_str, port_str = value.rsplit(":", 1)
    ipaddress.IPv4Address(ip_str)
    port = int(port_str)
    if not (1 <= port <= 65535):
        raise argparse.ArgumentTypeError("Relay port must be 1..65535")
    return ip_str, port


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Burrow Linux PCAP leak analyzer")
    parser.add_argument("--pcap", required=True, type=Path, help="Path to .pcap file")
    parser.add_argument(
        "--mode",
        required=True,
        choices=["mode_a", "mode_b", "fail_closed", "dns_only", "ipv6_only"],
        help="Assertion profile",
    )
    parser.add_argument(
        "--relay",
        default="198.51.100.10:51820",
        help="Expected Mullvad WireGuard relay IP:PORT",
    )
    parser.add_argument("--no-allow-arp", action="store_true", help="Disallow ARP frames")
    parser.add_argument(
        "--no-strict-wg",
        action="store_true",
        help="Skip WireGuard header validation on relay UDP packets",
    )
    parser.add_argument(
        "--require-relay-traffic",
        action="store_true",
        help="Fail if zero WireGuard relay packets are observed",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    try:
        relay_ip, relay_port = parse_relay(args.relay)
        result = analyze_pcap(
            pcap_path=args.pcap,
            mode=args.mode,
            relay_ip=relay_ip,
            relay_port=relay_port,
            allow_arp=not args.no_allow_arp,
            strict_wg=not args.no_strict_wg,
            require_relay_traffic=args.require_relay_traffic,
        )
    except Exception as exc:
        if args.json:
            print(json.dumps({"passed": False, "error": str(exc)}))
        else:
            print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.json:
        payload = asdict(result)
        print(json.dumps(payload, indent=2))
    else:
        status = "PASS" if result.passed else "FAIL"
        print(
            f"[{status}] mode={result.mode} total={result.total_packets} "
            f"wg_relay={result.wireguard_relay_packets} arp={result.arp_packets} "
            f"ipv6={result.ipv6_packets} dns={result.dns_packets} "
            f"violations={len(result.violations)}"
        )
        for v in result.violations[:20]:
            print(f"  pkt#{v.index} @{v.timestamp:.6f} [{v.reason}] {v.summary}")

    return 0 if result.passed else 1


if __name__ == "__main__":
    sys.exit(main())
