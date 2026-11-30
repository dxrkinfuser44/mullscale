#!/usr/bin/env python3
"""Unit tests for pcap_analyzer.py (stdlib only, run with python3 -I)."""

from __future__ import annotations

import ipaddress
import struct
import tempfile
import unittest
from pathlib import Path

import pcap_analyzer as pa

RELAY_IP = "198.51.100.10"
RELAY_PORT = 51820


def build_pcap(frames: list[bytes]) -> bytes:
    header = struct.pack("<IHHIIII", pa.PCAP_MAGIC_US_LE, 2, 4, 0, 0, 65535, pa.DLT_EN10MB)
    chunks = [header]
    for i, frame in enumerate(frames, start=1):
        chunks.append(struct.pack("<IIII", 1700000000 + i, 0, len(frame), len(frame)))
        chunks.append(frame)
    return b"".join(chunks)


def eth_frame(ethertype: int, payload: bytes) -> bytes:
    return b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb" + struct.pack("!H", ethertype) + payload


def ipv4_udp(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    udp_len = 8 + len(payload)
    udp_hdr = struct.pack("!HHHH", sport, dport, udp_len, 0)
    total_len = 20 + udp_len
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        64,
        pa.IPPROTO_UDP,
        0,
        ipaddress.IPv4Address(src).packed,
        ipaddress.IPv4Address(dst).packed,
    )
    return eth_frame(pa.ETHERTYPE_IPV4, ip_hdr + udp_hdr + payload)


def ipv6_udp(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    udp_len = 8 + len(payload)
    udp_hdr = struct.pack("!HHHH", sport, dport, udp_len, 0)
    ip6_hdr = struct.pack(
        "!IHBB16s16s",
        0x60000000,
        udp_len,
        pa.IPPROTO_UDP,
        64,
        ipaddress.IPv6Address(src).packed,
        ipaddress.IPv6Address(dst).packed,
    )
    return eth_frame(pa.ETHERTYPE_IPV6, ip6_hdr + udp_hdr + payload)


def wg_transport_payload(body_len: int = 64) -> bytes:
    return b"\x04\x00\x00\x00" + (b"\xaa" * body_len)


class PcapAnalyzerTests(unittest.TestCase):
    def _write_pcap(self, frames: list[bytes]) -> Path:
        tmp = tempfile.NamedTemporaryFile(suffix=".pcap", delete=False)
        tmp.write(build_pcap(frames))
        tmp.close()
        self.addCleanup(lambda: Path(tmp.name).unlink(missing_ok=True))
        return Path(tmp.name)

    def test_mode_a_allows_only_wireguard_relay_and_arp(self) -> None:
        pcap = self._write_pcap(
            [
                eth_frame(pa.ETHERTYPE_ARP, b"\x00" * 28),
                ipv4_udp("192.0.2.2", RELAY_IP, 44444, RELAY_PORT, wg_transport_payload()),
                ipv4_udp(RELAY_IP, "192.0.2.2", RELAY_PORT, 44444, wg_transport_payload()),
            ]
        )
        res = pa.analyze_pcap(pcap, "mode_a", RELAY_IP, RELAY_PORT, require_relay_traffic=True)
        self.assertTrue(res.passed, res.violations)
        self.assertEqual(res.wireguard_relay_packets, 2)
        self.assertEqual(res.arp_packets, 1)

    def test_mode_a_detects_dns_leak(self) -> None:
        pcap = self._write_pcap(
            [
                ipv4_udp("192.0.2.2", RELAY_IP, 44444, RELAY_PORT, wg_transport_payload()),
                ipv4_udp("192.0.2.2", "192.0.2.53", 55555, 53, b"\x12\x34dns"),
            ]
        )
        res = pa.analyze_pcap(pcap, "mode_a", RELAY_IP, RELAY_PORT)
        self.assertFalse(res.passed)
        self.assertEqual(res.dns_packets, 1)
        self.assertEqual(res.violations[0].reason, "dns_leak")

    def test_mode_a_detects_ipv6_leak(self) -> None:
        pcap = self._write_pcap(
            [
                ipv6_udp("2001:db8:1::2", "2001:db8:2::50", 50000, 80, b"hi"),
            ]
        )
        res = pa.analyze_pcap(pcap, "mode_a", RELAY_IP, RELAY_PORT)
        self.assertFalse(res.passed)
        self.assertEqual(res.ipv6_packets, 1)
        self.assertEqual(res.violations[0].reason, "ipv6_leak")

    def test_mode_a_detects_tailnet_or_non_wg_leak(self) -> None:
        pcap = self._write_pcap(
            [
                ipv4_udp("100.64.0.1", "100.64.0.2", 41641, 41641, b"tailnet-leak"),
            ]
        )
        res = pa.analyze_pcap(pcap, "mode_a", RELAY_IP, RELAY_PORT)
        self.assertFalse(res.passed)
        self.assertEqual(res.violations[0].reason, "non_relay_leak")

    def test_mode_a_rejects_non_wireguard_udp_to_relay_port(self) -> None:
        pcap = self._write_pcap(
            [
                ipv4_udp("192.0.2.2", RELAY_IP, 44444, RELAY_PORT, b"not-wireguard"),
            ]
        )
        res = pa.analyze_pcap(pcap, "mode_a", RELAY_IP, RELAY_PORT, strict_wg=True)
        self.assertFalse(res.passed)
        self.assertEqual(res.violations[0].reason, "non_wireguard_to_relay")

    def test_fail_closed_allows_empty_capture(self) -> None:
        pcap = self._write_pcap([])
        res = pa.analyze_pcap(pcap, "fail_closed", RELAY_IP, RELAY_PORT)
        self.assertTrue(res.passed)

    def test_mode_b_allows_underlay_but_blocks_cleartext_tailnet(self) -> None:
        pcap = self._write_pcap(
            [
                ipv4_udp("192.0.2.2", "203.0.113.50", 41641, 41641, b"derp-underlay"),
            ]
        )
        res_ok = pa.analyze_pcap(pcap, "mode_b", RELAY_IP, RELAY_PORT)
        self.assertTrue(res_ok.passed)

        pcap_leak = self._write_pcap(
            [
                ipv4_udp("100.64.0.1", "100.64.0.2", 1234, 8080, b"cleartext"),
            ]
        )
        res_bad = pa.analyze_pcap(pcap_leak, "mode_b", RELAY_IP, RELAY_PORT)
        self.assertFalse(res_bad.passed)
        self.assertEqual(res_bad.violations[0].reason, "tailnet_cleartext_leak")


if __name__ == "__main__":
    unittest.main()
