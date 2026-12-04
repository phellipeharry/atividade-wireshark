"""Step 3 analyzer: inspect Wireshark/tcpdump PCAP captures for WAN egress, RTT, and throughput."""

import argparse
from dataclasses import dataclass
import ipaddress
import shutil
import struct
import subprocess
from typing import Iterable


@dataclass
class PcapAnalysisReport:
    """Summary of network telemetry extracted from a packet capture."""

    total_packets: int
    total_bytes: int
    lan_bytes: int
    wan_bytes: int
    unique_hosts: list[str]
    external_ips: list[str]
    avg_tcp_syn_rtt_ms: float | None
    peak_throughput_mbps: float
    tcp_retransmissions_est: int
    zero_wan_verified: bool


def is_lan_or_local_ip(ip_str: str, lan_network: ipaddress.IPv4Network) -> bool:
    """Return True if IP belongs to the test LAN subnet, loopback, multicast, or broadcast."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    if ip_obj.is_multicast or ip_obj.is_loopback or ip_obj.is_link_local:
        return True
    if ip_str == "255.255.255.255" or ip_str == "0.0.0.0":
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in lan_network:
        return True
    return ip_obj.is_private


def analyze_packet_records(
    records: Iterable[tuple[float, str, str, int, int, int, int]],
    lan_cidr: str = "192.168.100.0/24",
    bucket_seconds: float = 0.25,
) -> PcapAnalysisReport:
    """Analyze parsed IPv4/TCP packet tuples: (ts, src_ip, dst_ip, length, tcp_flags, src_port, dst_port)."""
    lan_net = ipaddress.ip_network(lan_cidr, strict=False)

    total_packets = 0
    total_bytes = 0
    lan_bytes = 0
    wan_bytes = 0
    unique_hosts: set[str] = set()
    external_ips: set[str] = set()
    bucket_bytes: dict[int, int] = {}

    # Track SYN timestamps keyed by (client_ip, client_port, server_ip, server_port) for handshake RTT.
    syn_times: dict[tuple[str, int, str, int], float] = {}
    rtt_samples_ms: list[float] = []
    seen_seq_ports: set[tuple[str, int, str, int, int]] = set()
    retransmissions = 0
    first_ts: float | None = None

    for ts, src_ip, dst_ip, pkt_len, tcp_flags, src_port, dst_port in records:
        total_packets += 1
        total_bytes += pkt_len
        unique_hosts.add(src_ip)
        unique_hosts.add(dst_ip)

        if first_ts is None:
            first_ts = ts

        src_local = is_lan_or_local_ip(src_ip, lan_net)
        dst_local = is_lan_or_local_ip(dst_ip, lan_net)

        if src_local and dst_local:
            lan_bytes += pkt_len
        else:
            wan_bytes += pkt_len
            if not src_local:
                external_ips.add(src_ip)
            if not dst_local:
                external_ips.add(dst_ip)

        bucket_idx = max(0, int((ts - first_ts) / bucket_seconds))
        bucket_bytes[bucket_idx] = bucket_bytes.get(bucket_idx, 0) + pkt_len

        # TCP flags: SYN=0x02, ACK=0x10
        if tcp_flags == 0x02:
            key = (src_ip, src_port, dst_ip, dst_port)
            syn_times[key] = ts
            seq_key = (src_ip, src_port, dst_ip, dst_port, pkt_len)
            if seq_key in seen_seq_ports:
                retransmissions += 1
            seen_seq_ports.add(seq_key)
        elif tcp_flags == 0x12:
            key = (dst_ip, dst_port, src_ip, src_port)
            if key in syn_times:
                rtt_ms = (ts - syn_times.pop(key)) * 1000.0
                if rtt_ms >= 0:
                    rtt_samples_ms.append(rtt_ms)

    peak_bytes = max(bucket_bytes.values()) if bucket_bytes else 0
    peak_mbps = round((peak_bytes * 8.0) / bucket_seconds / 1_000_000.0, 4)
    avg_rtt = round(sum(rtt_samples_ms) / len(rtt_samples_ms), 3) if rtt_samples_ms else None

    return PcapAnalysisReport(
        total_packets=total_packets,
        total_bytes=total_bytes,
        lan_bytes=lan_bytes,
        wan_bytes=wan_bytes,
        unique_hosts=sorted(unique_hosts),
        external_ips=sorted(external_ips),
        avg_tcp_syn_rtt_ms=avg_rtt,
        peak_throughput_mbps=peak_mbps,
        tcp_retransmissions_est=retransmissions,
        zero_wan_verified=(wan_bytes == 0),
    )


def parse_classic_pcap(file_path: str) -> list[tuple[float, str, str, int, int, int, int]]:
    """Parse standard libpcap (.pcap) Ethernet/IPv4 captures without external dependencies."""
    with open(file_path, "rb") as fh:
        global_header = fh.read(24)
        if len(global_header) < 24:
            raise ValueError("Arquivo PCAP inválido ou truncado.")

        magic = global_header[:4]
        if magic == b"\xd4\xc3\xb2\xa1":
            endian = "<"
            nano = False
        elif magic == b"\xa1\xb2\xc3\xd4":
            endian = ">"
            nano = False
        elif magic == b"\x4d\x3c\xb2\xa1":
            endian = "<"
            nano = True
        elif magic == b"\xa1\xb2\x3c\x4d":
            endian = ">"
            nano = True
        else:
            raise ValueError("Formato não é libpcap clássico (.pcap). Use tshark para .pcapng.")

        records: list[tuple[float, str, str, int, int, int, int]] = []
        pkt_hdr_fmt = endian + "IIII"

        while True:
            pkt_hdr = fh.read(16)
            if not pkt_hdr or len(pkt_hdr) < 16:
                break
            ts_sec, ts_sub, incl_len, orig_len = struct.unpack(pkt_hdr_fmt, pkt_hdr)
            frame = fh.read(incl_len)
            if len(frame) < 34:  # Ethernet (14) + IPv4 min (20)
                continue

            eth_type = struct.unpack("!H", frame[12:14])[0]
            if eth_type != 0x0800:  # IPv4 only
                continue

            ip_start = 14
            ihl = (frame[ip_start] & 0x0F) * 4
            proto = frame[ip_start + 9]
            src_ip = ".".join(str(b) for b in frame[ip_start + 12 : ip_start + 16])
            dst_ip = ".".join(str(b) for b in frame[ip_start + 16 : ip_start + 20])

            tcp_flags = 0
            src_port = 0
            dst_port = 0
            tcp_start = ip_start + ihl
            if proto == 6 and len(frame) >= tcp_start + 14:
                src_port, dst_port = struct.unpack("!HH", frame[tcp_start : tcp_start + 4])
                tcp_flags = frame[tcp_start + 13]

            ts = ts_sec + (ts_sub / (1_000_000_000.0 if nano else 1_000_000.0))
            records.append((ts, src_ip, dst_ip, orig_len, tcp_flags, src_port, dst_port))

    return records


def parse_with_tshark(file_path: str) -> list[tuple[float, str, str, int, int, int, int]]:
    """Use Wireshark's `tshark` CLI to parse .pcapng or .pcap files."""
    cmd = [
        "tshark",
        "-r",
        file_path,
        "-Y",
        "ip",
        "-T",
        "fields",
        "-e",
        "frame.time_epoch",
        "-e",
        "ip.src",
        "-e",
        "ip.dst",
        "-e",
        "frame.len",
        "-e",
        "tcp.flags",
        "-e",
        "tcp.srcport",
        "-e",
        "tcp.dstport",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    records: list[tuple[float, str, str, int, int, int, int]] = []
    for line in proc.stdout.splitlines():
        cols = line.split("\t")
        if len(cols) < 4 or not cols[1] or not cols[2]:
            continue
        ts = float(cols[0])
        src_ip = cols[1].split(",")[0]
        dst_ip = cols[2].split(",")[0]
        pkt_len = int(cols[3] or 0)
        flags_raw = cols[4] if len(cols) > 4 and cols[4] else "0x0"
        tcp_flags = int(flags_raw, 16) if flags_raw.startswith("0x") else int(flags_raw or 0)
        src_port = int(cols[5]) if len(cols) > 5 and cols[5] else 0
        dst_port = int(cols[6]) if len(cols) > 6 and cols[6] else 0
        records.append((ts, src_ip, dst_ip, pkt_len, tcp_flags, src_port, dst_port))
    return records


def main() -> int:
    """CLI entry point for analyzing PCAP/PCAPNG traffic captures."""
    parser = argparse.ArgumentParser(
        description="Analisa capturas do Wireshark (.pcap/.pcapng) para atestar 0 Bytes WAN, RTT e throughput."
    )
    parser.add_argument("capture_file", help="Caminho para o arquivo .pcap ou .pcapng")
    parser.add_argument(
        "--lan-cidr",
        default="192.168.100.0/24",
        help="Sub-rede local isolada (padrão: 192.168.100.0/24)",
    )
    args = parser.parse_args()

    if args.capture_file.lower().endswith(".pcap"):
        records = parse_classic_pcap(args.capture_file)
    elif shutil.which("tshark"):
        records = parse_with_tshark(args.capture_file)
    else:
        raise RuntimeError(
            "Arquivos .pcapng exigem `tshark` instalado no PATH, ou exporte no Wireshark como libpcap (.pcap)."
        )

    report = analyze_packet_records(records, lan_cidr=args.lan_cidr)
    print("=== Análise de Captura Wireshark (Topologia Off-Grid) ===")
    print(f"Total de pacotes IPv4     : {report.total_packets}")
    print(f"Tráfego LAN               : {report.lan_bytes} Bytes")
    print(f"Tráfego WAN (Externo)     : {report.wan_bytes} Bytes")
    print(f"RTT TCP SYN/SYN-ACK médio : {report.avg_tcp_syn_rtt_ms} ms")
    print(f"Throughput LAN (Pico)     : {report.peak_throughput_mbps} Mbps")
    print(f"Hosts observados          : {', '.join(report.unique_hosts)}")
    print(f"IPs externos detectados   : {report.external_ips or ['Nenhum (0 Bytes WAN)']}")
    print(f"Zero-Trust Off-Grid       : {'APROVADO' if report.zero_wan_verified else 'FALHA (VAZAMENTO WAN)'}")
    return 0 if report.zero_wan_verified else 1


if __name__ == "__main__":
    raise SystemExit(main())
