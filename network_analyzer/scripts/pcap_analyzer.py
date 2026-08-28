#!/usr/bin/env python3
"""
pcap_analyzer.py

First step of the home network monitoring project.
Reads a PCAP file and reports:
  - protocol breakdown (TCP/UDP/ICMP/other)
  - top talkers (by IP, by bytes and by packet count)
  - packet size stats
  - top destination ports (useful for spotting apps/services)

Usage:
    python3 pcap_analyzer.py capture.pcap
    python3 pcap_analyzer.py capture.pcap --top 15

Notes:
  - Uses scapy's PcapReader (streaming), NOT rdpcap(), so this scales to
    large captures without loading the whole file into memory at once.
  - Works on any pcap/pcapng file: a quick tcpdump capture on your VM's
    own interface today, or later the mirrored switch traffic.

Install dependency (on your Ubuntu VM):
    pip install scapy --break-system-packages
"""

import argparse
import sys
from collections import Counter, defaultdict

try:
    from scapy.all import PcapReader, IP, TCP, UDP, ICMP
except ImportError:
    sys.exit(
        "scapy is not installed.\n"
        "Install it with: pip install scapy --break-system-packages"
    )


def human_bytes(n):
    """Format a byte count as a human-readable string."""
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}TB"


def analyze(pcap_path, top_n=10):
    protocol_counts = Counter()
    bytes_per_ip = defaultdict(int)
    packets_per_ip = defaultdict(int)
    dest_ports = Counter()
    packet_sizes = []
    total_packets = 0

    print(f"Reading {pcap_path} ...\n")

    with PcapReader(pcap_path) as reader:
        for pkt in reader:
            total_packets += 1
            packet_sizes.append(len(pkt))

            if IP not in pkt:
                protocol_counts["non-IP"] += 1
                continue

            src = pkt[IP].src
            dst = pkt[IP].dst
            size = len(pkt)

            bytes_per_ip[src] += size
            packets_per_ip[src] += 1

            if TCP in pkt:
                protocol_counts["TCP"] += 1
                dest_ports[pkt[TCP].dport] += 1
            elif UDP in pkt:
                protocol_counts["UDP"] += 1
                dest_ports[pkt[UDP].dport] += 1
            elif ICMP in pkt:
                protocol_counts["ICMP"] += 1
            else:
                protocol_counts["other-IP"] += 1

    if total_packets == 0:
        print("No packets found in this file.")
        return

    # --- Report ---
    print("=" * 50)
    print(f"Total packets: {total_packets}")
    print(f"Total bytes:   {human_bytes(sum(packet_sizes))}")
    print(f"Avg pkt size:  {sum(packet_sizes) / total_packets:.1f} bytes")
    print(f"Min / Max:     {min(packet_sizes)} / {max(packet_sizes)} bytes")

    print("\n--- Protocol breakdown ---")
    for proto, count in protocol_counts.most_common():
        pct = 100 * count / total_packets
        print(f"  {proto:10s} {count:8d}  ({pct:.1f}%)")

    print(f"\n--- Top {top_n} talkers by bytes sent ---")
    for ip, total in Counter(bytes_per_ip).most_common(top_n):
        print(f"  {ip:16s} {human_bytes(total):>10s}  ({packets_per_ip[ip]} pkts)")

    print(f"\n--- Top {top_n} destination ports ---")
    for port, count in dest_ports.most_common(top_n):
        print(f"  port {port:<6d} {count:6d} packets")

    print("=" * 50)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Basic PCAP traffic analyzer")
    parser.add_argument("pcap", help="Path to a .pcap or .pcapng file")
    parser.add_argument(
        "--top", type=int, default=10, help="Number of top entries to show (default: 10)"
    )
    args = parser.parse_args()
    analyze(args.pcap, top_n=args.top)
