"""Unit tests for off-grid routing checks and binary PCAP traffic analysis."""

import pathlib
import socket
import struct
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from analyze_pcap import analyze_packet_records, parse_classic_pcap  # noqa: E402
from check_offgrid import (  # noqa: E402
    is_private_gateway,
    parse_default_gateways_linux,
    parse_default_gateways_windows,
)


def _build_eth_ipv4_tcp_frame(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    tcp_flags: int,
) -> bytes:
    """Build a minimal Ethernet + IPv4 + TCP frame for PCAP parser verification."""
    eth_hdr = b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x11\x22\x33\x44\x55\x66" + struct.pack("!H", 0x0800)
    src_bytes = socket.inet_aton(src_ip)
    dst_bytes = socket.inet_aton(dst_ip)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,  # Version=4, IHL=5 (20 bytes)
        0,
        40,    # Total length
        1,
        0,
        64,    # TTL
        6,     # Protocol = TCP
        0,
        src_bytes,
        dst_bytes,
    )
    tcp_hdr = struct.pack("!HHIIBBHHH", src_port, dst_port, 100, 0, 0x50, tcp_flags, 65535, 0, 0)
    return eth_hdr + ip_hdr + tcp_hdr


def _write_test_pcap(path: pathlib.Path, frames: list[tuple[float, bytes]]) -> None:
    """Write frames into a standard little-endian libpcap file."""
    with open(path, "wb") as fh:
        # magic, major=2, minor=4, thiszone=0, sigfigs=0, snaplen=65535, network=1 (Ethernet)
        fh.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, frame in frames:
            sec = int(ts)
            usec = int((ts - sec) * 1_000_000)
            fh.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            fh.write(frame)


class NetworkScriptsTests(unittest.TestCase):
    """Verify Step 1 routing parsers and Step 3 PCAP analysis."""

    def test_parse_windows_and_linux_gateways(self) -> None:
        win_out = """
        IPv4 Route Table
        Active Routes:
        Network Destination        Netmask          Gateway       Interface  Metric
                  0.0.0.0          0.0.0.0    192.168.100.1   192.168.100.20     25
                127.0.0.0        255.0.0.0         On-link         127.0.0.1    331
        """
        self.assertEqual(parse_default_gateways_windows(win_out), ["192.168.100.1"])
        self.assertTrue(is_private_gateway("192.168.100.1"))
        self.assertFalse(is_private_gateway("200.160.2.3"))

        linux_out = "default via 192.168.100.1 dev wlan0 proto dhcp metric 600\n192.168.100.0/24 dev wlan0"
        self.assertEqual(parse_default_gateways_linux(linux_out), ["192.168.100.1"])

    def test_pcap_zero_wan_verified_and_rtt(self) -> None:
        frames = [
            (1000.000, _build_eth_ipv4_tcp_frame("192.168.100.20", "192.168.100.10", 51000, 11434, 0x02)),
            (1000.002, _build_eth_ipv4_tcp_frame("192.168.100.10", "192.168.100.20", 11434, 51000, 0x12)),
            (1000.003, _build_eth_ipv4_tcp_frame("192.168.100.20", "192.168.100.10", 51000, 11434, 0x10)),
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            pcap_path = pathlib.Path(tmpdir) / "offgrid.pcap"
            _write_test_pcap(pcap_path, frames)
            records = parse_classic_pcap(str(pcap_path))

        report = analyze_packet_records(records, lan_cidr="192.168.100.0/24")
        self.assertTrue(report.zero_wan_verified)
        self.assertEqual(report.wan_bytes, 0)
        self.assertEqual(report.total_packets, 3)
        self.assertAlmostEqual(report.avg_tcp_syn_rtt_ms or 0.0, 2.0, places=2)
        self.assertEqual(report.unique_hosts, ["192.168.100.10", "192.168.100.20"])

    def test_pcap_detects_wan_leak(self) -> None:
        frames = [
            (1000.000, _build_eth_ipv4_tcp_frame("192.168.100.20", "192.168.100.10", 51000, 11434, 0x02)),
            (1000.010, _build_eth_ipv4_tcp_frame("192.168.100.20", "8.8.8.8", 51001, 443, 0x02)),
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            pcap_path = pathlib.Path(tmpdir) / "leak.pcap"
            _write_test_pcap(pcap_path, frames)
            records = parse_classic_pcap(str(pcap_path))

        report = analyze_packet_records(records, lan_cidr="192.168.100.0/24")
        self.assertFalse(report.zero_wan_verified)
        self.assertGreater(report.wan_bytes, 0)
        self.assertEqual(report.external_ips, ["8.8.8.8"])


if __name__ == "__main__":
    unittest.main()
