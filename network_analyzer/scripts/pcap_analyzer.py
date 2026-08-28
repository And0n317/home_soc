#!/usr/bin/env python3

"""
pcap_analyzer.py

Network traffic analyzer for the Home SOC project.

Features:
    - Protocol breakdown
    - Packet statistics
    - Top talkers
    - Top conversations
    - Top network flows
    - Source/destination ports
    - TCP flags
    - ICMP statistics
    - DNS query extraction
    - IPv4 / IPv6 / ARP statistics
    - MAC address tracking
    - Internal vs external traffic
    - External destination tracking
    - Basic port-scan detection
    - Flow duration
    - JSON export

Usage:
    python3 pcap_analyzer.py capture.pcap
    python3 pcap_analyzer.py capture.pcap --top 15
    python3 pcap_analyzer.py capture.pcap --json results.json

Dependency:
    pip install scapy --break-system-packages
"""

import argparse
import json
import ipaddress
import sys

from collections import Counter, defaultdict

try:
    from scapy.all import (
        PcapReader,
        IP,
        IPv6,
        TCP,
        UDP,
        ICMP,
        DNS,
        DNSQR,
        ARP,
    )
except ImportError:
    sys.exit(
        "Scapy is not installed.\n"
        "Install it with:\n"
        "pip install scapy --break-system-packages"
    )


# ============================================================
# Helpers
# ============================================================

def human_bytes(n):
    """Format bytes into a human-readable representation."""

    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:.1f}{unit}"
        n /= 1024

    return f"{n:.1f}PB"


def is_private_ip(ip):
    """Return True if IP belongs to a private/reserved network."""

    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def get_ip_version(pkt):
    """Return IPv4, IPv6 or None."""

    if IP in pkt:
        return "IPv4"

    if IPv6 in pkt:
        return "IPv6"

    return None


def get_src_dst(pkt):
    """Return source and destination IPs."""

    if IP in pkt:
        return pkt[IP].src, pkt[IP].dst

    if IPv6 in pkt:
        return pkt[IPv6].src, pkt[IPv6].dst

    return None, None


def protocol_name(pkt):
    """Return the transport/network protocol."""

    if TCP in pkt:
        return "TCP"

    if UDP in pkt:
        return "UDP"

    if ICMP in pkt:
        return "ICMP"

    if ARP in pkt:
        return "ARP"

    if IPv6 in pkt:
        return "IPv6"

    if IP in pkt:
        return "other-IP"

    return "non-IP"


# ============================================================
# Main analyzer
# ============================================================

def analyze(pcap_path, top_n=10, json_path=None):

    # --------------------------------------------------------
    # Global statistics
    # --------------------------------------------------------

    protocol_counts = Counter()

    ip_version_counts = Counter()

    packet_sizes = []

    total_packets = 0
    total_bytes = 0

    # --------------------------------------------------------
    # IP statistics
    # --------------------------------------------------------

    bytes_per_ip = defaultdict(int)
    packets_per_ip = defaultdict(int)

    mac_to_ip = defaultdict(set)

    # --------------------------------------------------------
    # Ports
    # --------------------------------------------------------

    src_ports = Counter()
    dst_ports = Counter()

    # --------------------------------------------------------
    # TCP
    # --------------------------------------------------------

    tcp_flags = Counter()

    # --------------------------------------------------------
    # ICMP
    # --------------------------------------------------------

    icmp_types = Counter()

    # --------------------------------------------------------
    # DNS
    # --------------------------------------------------------

    dns_queries = Counter()

    # --------------------------------------------------------
    # Flows
    #
    # key:
    # (src, src_port, dst, dst_port, protocol)
    # --------------------------------------------------------

    flows = defaultdict(
        lambda: {
            "packets": 0,
            "bytes": 0,
            "first_seen": None,
            "last_seen": None,
        }
    )

    # --------------------------------------------------------
    # Bidirectional conversations
    #
    # We normalize the endpoints so:
    #
    # A:1234 -> B:22
    # B:22   -> A:1234
    #
    # become one conversation.
    # --------------------------------------------------------

    conversations = defaultdict(
        lambda: {
            "packets": 0,
            "bytes": 0,
            "first_seen": None,
            "last_seen": None,
        }
    )

    # --------------------------------------------------------
    # External traffic
    # --------------------------------------------------------

    internal_to_external = Counter()
    external_to_internal = Counter()

    external_destinations = Counter()

    # --------------------------------------------------------
    # Port scan detection
    #
    # src_ip -> set(destination ports)
    # --------------------------------------------------------

    ports_per_source = defaultdict(set)

    print(f"Reading {pcap_path} ...\n")

    # ========================================================
    # PCAP READER
    # ========================================================

    try:

        with PcapReader(pcap_path) as reader:

            for pkt in reader:

                total_packets += 1

                packet_size = len(pkt)

                total_bytes += packet_size

                packet_sizes.append(packet_size)

                # ------------------------------------------------
                # Timestamp
                # ------------------------------------------------

                timestamp = float(pkt.time)

                # ------------------------------------------------
                # Protocol
                # ------------------------------------------------

                proto = protocol_name(pkt)

                protocol_counts[proto] += 1

                # ------------------------------------------------
                # IP version
                # ------------------------------------------------

                version = get_ip_version(pkt)

                if version:
                    ip_version_counts[version] += 1

                # ------------------------------------------------
                # ARP
                # ------------------------------------------------

                if ARP in pkt:

                    src_ip = pkt[ARP].psrc
                    dst_ip = pkt[ARP].pdst

                    src_mac = pkt[ARP].hwsrc
                    dst_mac = pkt[ARP].hwdst

                    if src_ip:
                        mac_to_ip[src_mac].add(src_ip)

                    if dst_ip:
                        mac_to_ip[dst_mac].add(dst_ip)

                    continue

                # ------------------------------------------------
                # IP
                # ------------------------------------------------

                src, dst = get_src_dst(pkt)

                if not src or not dst:
                    continue

                # ------------------------------------------------
                # IP statistics
                # ------------------------------------------------

                bytes_per_ip[src] += packet_size

                packets_per_ip[src] += 1

                # ------------------------------------------------
                # MAC tracking
                # ------------------------------------------------

                if hasattr(pkt, "src"):

                    mac = pkt.src

                    if mac:
                        mac_to_ip[mac].add(src)

                # ------------------------------------------------
                # Ports
                # ------------------------------------------------

                src_port = None
                dst_port = None

                if TCP in pkt:

                    src_port = pkt[TCP].sport
                    dst_port = pkt[TCP].dport

                    src_ports[src_port] += 1
                    dst_ports[dst_port] += 1

                    # TCP flags

                    flags = pkt[TCP].flags

                    if "S" in flags:
                        tcp_flags["SYN"] += 1

                    if "A" in flags:
                        tcp_flags["ACK"] += 1

                    if "F" in flags:
                        tcp_flags["FIN"] += 1

                    if "R" in flags:
                        tcp_flags["RST"] += 1

                    if "P" in flags:
                        tcp_flags["PSH"] += 1

                    if "U" in flags:
                        tcp_flags["URG"] += 1

                elif UDP in pkt:

                    src_port = pkt[UDP].sport
                    dst_port = pkt[UDP].dport

                    src_ports[src_port] += 1
                    dst_ports[dst_port] += 1

                # ------------------------------------------------
                # ICMP
                # ------------------------------------------------

                if ICMP in pkt:

                    icmp_types[pkt[ICMP].type] += 1

                # ------------------------------------------------
                # DNS
                # ------------------------------------------------

                if DNS in pkt and DNSQR in pkt:

                    try:

                        query = pkt[DNSQR].qname.decode(errors="ignore")

                        query = query.rstrip(".")

                        dns_queries[query] += 1

                    except Exception:
                        pass

                # ------------------------------------------------
                # Flow
                # ------------------------------------------------

                if src_port is not None:

                    flow_key = (
                        src,
                        src_port,
                        dst,
                        dst_port,
                        proto,
                    )

                    flow = flows[flow_key]

                    flow["packets"] += 1

                    flow["bytes"] += packet_size

                    if flow["first_seen"] is None:
                        flow["first_seen"] = timestamp

                    flow["last_seen"] = timestamp

                    # ------------------------------------------------
                    # Port scan tracking
                    # ------------------------------------------------

                    ports_per_source[src].add(dst_port)

                    # ------------------------------------------------
                    # Bidirectional conversation
                    # ------------------------------------------------

                    endpoint_a = (src, src_port)
                    endpoint_b = (dst, dst_port)

                    conversation_key = (
                        min(endpoint_a, endpoint_b),
                        max(endpoint_a, endpoint_b),
                        proto,
                    )

                    conversation = conversations[conversation_key]

                    conversation["packets"] += 1

                    conversation["bytes"] += packet_size

                    if conversation["first_seen"] is None:
                        conversation["first_seen"] = timestamp

                    conversation["last_seen"] = timestamp

                # ------------------------------------------------
                # Internal / external
                # ------------------------------------------------

                src_private = is_private_ip(src)

                dst_private = is_private_ip(dst)

                if src_private and not dst_private:

                    internal_to_external[dst] += packet_size

                    external_destinations[dst] += packet_size

                elif not src_private and dst_private:

                    external_to_internal[src] += packet_size

    except FileNotFoundError:

        sys.exit(f"PCAP file not found: {pcap_path}")

    except Exception as e:

        sys.exit(f"Error reading PCAP: {e}")

    # ========================================================
    # EMPTY CAPTURE
    # ========================================================

    if total_packets == 0:

        print("No packets found.")

        return

    # ========================================================
    # REPORT
    # ========================================================

    print("=" * 70)

    print("PCAP ANALYSIS")

    print("=" * 70)

    print(f"File:          {pcap_path}")

    print(f"Total packets: {total_packets}")

    print(f"Total bytes:   {human_bytes(total_bytes)}")

    print(
        f"Avg pkt size:  "
        f"{total_bytes / total_packets:.1f} bytes"
    )

    print(
        f"Min / Max:     "
        f"{min(packet_sizes)} / {max(packet_sizes)} bytes"
    )

    # ========================================================
    # Protocol breakdown
    # ========================================================

    print("\n--- Protocol breakdown ---")

    for proto, count in protocol_counts.most_common():

        pct = 100 * count / total_packets

        print(
            f"  {proto:10s}"
            f" {count:8d}"
            f"  ({pct:.1f}%)"
        )

    # ========================================================
    # IP versions
    # ========================================================

    print("\n--- IP versions ---")

    for version, count in ip_version_counts.most_common():

        print(
            f"  {version:10s}"
            f" {count:8d}"
        )

    # ========================================================
    # Top talkers
    # ========================================================

    print(
        f"\n--- Top {top_n} talkers by bytes sent ---"
    )

    for ip, total in Counter(bytes_per_ip).most_common(top_n):

        print(
            f"  {ip:40s}"
            f" {human_bytes(total):>10s}"
            f"  ({packets_per_ip[ip]} pkts)"
        )

    # ========================================================
    # Source ports
    # ========================================================

    print(
        f"\n--- Top {top_n} source ports ---"
    )

    for port, count in src_ports.most_common(top_n):

        print(
            f"  port {port:<6d}"
            f" {count:6d} packets"
        )

    # ========================================================
    # Destination ports
    # ========================================================

    print(
        f"\n--- Top {top_n} destination ports ---"
    )

    for port, count in dst_ports.most_common(top_n):

        print(
            f"  port {port:<6d}"
            f" {count:6d} packets"
        )

    # ========================================================
    # TCP flags
    # ========================================================

    if tcp_flags:

        print("\n--- TCP flags ---")

        for flag, count in tcp_flags.most_common():

            print(
                f"  {flag:8s}"
                f" {count:8d}"
            )

    # ========================================================
    # ICMP
    # ========================================================

    if icmp_types:

        print("\n--- ICMP types ---")

        icmp_names = {
            0: "Echo Reply",
            3: "Destination Unreachable",
            5: "Redirect",
            8: "Echo Request",
            11: "Time Exceeded",
        }

        for icmp_type, count in icmp_types.most_common():

            name = icmp_names.get(
                icmp_type,
                "Unknown"
            )

            print(
                f"  type {icmp_type:<3d}"
                f" {name:<25s}"
                f" {count:6d}"
            )

    # ========================================================
    # DNS
    # ========================================================

    if dns_queries:

        print(
            f"\n--- Top {top_n} DNS queries ---"
        )

        for domain, count in dns_queries.most_common(top_n):

            print(
                f"  {domain:50s}"
                f" {count:5d}"
            )

    # ========================================================
    # Conversations
    # ========================================================

    print(
        f"\n--- Top {top_n} conversations by bytes ---"
    )

    sorted_conversations = sorted(
        conversations.items(),
        key=lambda x: x[1]["bytes"],
        reverse=True,
    )

    for key, data in sorted_conversations[:top_n]:

        endpoint_a, endpoint_b, proto = key

        a_ip, a_port = endpoint_a
        b_ip, b_port = endpoint_b

        duration = (
            data["last_seen"] -
            data["first_seen"]
        )

        print(
            f"  {a_ip}:{a_port}"
            f" <-> "
            f"{b_ip}:{b_port}"
        )

        print(
            f"      {proto}"
            f" | {data['packets']} packets"
            f" | {human_bytes(data['bytes'])}"
            f" | {duration:.3f}s"
        )

    # ========================================================
    # Flows
    # ========================================================

    print(
        f"\n--- Top {top_n} flows by bytes ---"
    )

    sorted_flows = sorted(
        flows.items(),
        key=lambda x: x[1]["bytes"],
        reverse=True,
    )

    for key, data in sorted_flows[:top_n]:

        src, src_port, dst, dst_port, proto = key

        duration = (
            data["last_seen"] -
            data["first_seen"]
        )

        print(
            f"  {src}:{src_port}"
            f" -> "
            f"{dst}:{dst_port}"
        )

        print(
            f"      {proto}"
            f" | {data['packets']} packets"
            f" | {human_bytes(data['bytes'])}"
            f" | {duration:.3f}s"
        )

    # ========================================================
    # Internal / external
    # ========================================================

    print("\n--- Traffic classification ---")

    internal_external_bytes = sum(
        internal_to_external.values()
    )

    external_internal_bytes = sum(
        external_to_internal.values()
    )

    print(
        f"  Internal -> External:"
        f" {human_bytes(internal_external_bytes)}"
    )

    print(
        f"  External -> Internal:"
        f" {human_bytes(external_internal_bytes)}"
    )

    # ========================================================
    # External destinations
    # ========================================================

    if external_destinations:

        print(
            f"\n--- Top {top_n} external destinations ---"
        )

        for ip, total in external_destinations.most_common(
            top_n
        ):

            print(
                f"  {ip:40s}"
                f" {human_bytes(total):>10s}"
            )

    # ========================================================
    # MAC addresses
    # ========================================================

    if mac_to_ip:

        print(
            f"\n--- MAC / IP mappings ---"
        )

        for mac, ips in list(mac_to_ip.items())[:top_n]:

            ip_list = ", ".join(sorted(ips))

            print(
                f"  {mac:20s}"
                f" -> {ip_list}"
            )

    # ========================================================
    # Port scan detection
    # ========================================================

    print("\n--- Security detections ---")

    detections_found = False

    for src_ip, ports in ports_per_source.items():

        if len(ports) >= 10:

            detections_found = True

            print(
                f"  [WARNING] Possible port scan:"
                f" {src_ip}"
                f" contacted {len(ports)}"
                f" destination ports"
            )

    if not detections_found:

        print("  No basic security anomalies detected.")

    # ========================================================
    # Final
    # ========================================================

    print("=" * 70)

    # ========================================================
    # JSON EXPORT
    # ========================================================

    if json_path:

        result = {

            "pcap": pcap_path,

            "summary": {
                "total_packets": total_packets,
                "total_bytes": total_bytes,
                "average_packet_size":
                    total_bytes / total_packets,
                "min_packet_size":
                    min(packet_sizes),
                "max_packet_size":
                    max(packet_sizes),
            },

            "protocols":
                dict(protocol_counts),

            "ip_versions":
                dict(ip_version_counts),

            "talkers": [
                {
                    "ip": ip,
                    "bytes": total,
                    "packets": packets_per_ip[ip],
                }
                for ip, total
                in Counter(bytes_per_ip).most_common(top_n)
            ],

            "source_ports":
                dict(src_ports.most_common(top_n)),

            "destination_ports":
                dict(dst_ports.most_common(top_n)),

            "tcp_flags":
                dict(tcp_flags),

            "icmp_types":
                dict(icmp_types),

            "dns_queries":
                dict(dns_queries),

            "external_destinations":
                dict(external_destinations),

        }

        with open(
            json_path,
            "w",
            encoding="utf-8"
        ) as f:

            json.dump(
                result,
                f,
                indent=4
            )

        print(
            f"\nJSON report saved to: {json_path}"
        )


# ============================================================
# CLI
# ============================================================

if __name__ == "__main__":

    parser = argparse.ArgumentParser(
        description="Home SOC PCAP analyzer"
    )

    parser.add_argument(
        "pcap",
        help="Path to .pcap or .pcapng file"
    )

    parser.add_argument(
        "--top",
        type=int,
        default=10,
        help="Number of top entries to display"
    )

    parser.add_argument(
        "--json",
        help="Export analysis results to JSON"
    )

    args = parser.parse_args()

    analyze(
        args.pcap,
        top_n=args.top,
        json_path=args.json
    )
