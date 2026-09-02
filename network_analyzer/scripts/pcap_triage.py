#!/usr/bin/env python3
"""
pcap_triage.py

Scans a directory of rotated PCAP files (from capture_rotate.sh) and
decides which ones are "relevant" (worth keeping) vs "boring" (safe to
delete), based on three heuristics tuned for a home network:

  1. Uncommon destination ports  - traffic to ports outside a whitelist
     of normal home traffic (web, DNS, common streaming/gaming, etc.)
  2. High traffic volume         - total bytes above a threshold
  3. Many unique external IPs    - a device suddenly talking to lots of
     different outside addresses can indicate scanning or beaconing

A pcap is kept if it trips ANY of the three thresholds. Everything else
is deleted. Run this periodically (e.g. via cron every hour) after
capture_rotate.sh has produced some finished files.

Usage:
    python3 pcap_triage.py <captures_dir> [--dry-run]

    --dry-run   Show what WOULD be deleted, without actually deleting.
                Recommended for your first few runs to sanity-check the
                thresholds before trusting it to delete automatically.

Tune the thresholds below once you've seen what "normal" traffic on
your network actually looks like - the defaults are a reasonable
starting point, not gospel.
"""

import argparse
import ipaddress
import sys
from pathlib import Path

try:
    from scapy.all import PcapReader, IP, TCP, UDP
except ImportError:
    sys.exit(
        "scapy is not installed.\n"
        "Install it with: pip install scapy --break-system-packages"
    )

# ── Tunable thresholds ──────────────────────────────────────────────
# Common ports for normal home traffic - anything outside this list
# counts toward the "uncommon port" trigger.
COMMON_PORTS = {
    80, 443,            # web
    53,                 # DNS
    123,                # NTP
    5353,               # mDNS
    22,                 # SSH (you use this yourself)
    67, 68,             # DHCP
    993, 995, 587, 465, # mail
    3478, 3479,         # STUN (video calls, gaming)
    1900,               # UPnP/SSDP
}
UNCOMMON_PORT_HITS_THRESHOLD = 20     # how many uncommon-port packets before flagging
VOLUME_THRESHOLD_BYTES = 150_000_000  # ~150MB - flag if a file is unusually full of traffic
UNIQUE_EXTERNAL_IPS_THRESHOLD = 40    # flag if talking to many different outside IPs

# Your local subnet(s) - used to tell "external" IPs apart from local ones.
# Adjust to match your actual home network range.
LOCAL_NETWORKS = [
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
]


def is_local(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(ip in net for net in LOCAL_NETWORKS)


def evaluate_pcap(path):
    """Returns (keep: bool, reasons: list[str])"""
    uncommon_port_hits = 0
    total_bytes = 0
    external_ips = set()

    with PcapReader(str(path)) as reader:
        for pkt in reader:
            total_bytes += len(pkt)
            if IP not in pkt:
                continue

            dst = pkt[IP].dst
            if not is_local(dst):
                external_ips.add(dst)

            port = None
            if TCP in pkt:
                port = pkt[TCP].dport
            elif UDP in pkt:
                port = pkt[UDP].dport

            if port is not None and port not in COMMON_PORTS:
                uncommon_port_hits += 1

    reasons = []
    if uncommon_port_hits >= UNCOMMON_PORT_HITS_THRESHOLD:
        reasons.append(f"{uncommon_port_hits} packets on uncommon ports")
    if total_bytes >= VOLUME_THRESHOLD_BYTES:
        reasons.append(f"high volume: {total_bytes / 1_000_000:.0f}MB")
    if len(external_ips) >= UNIQUE_EXTERNAL_IPS_THRESHOLD:
        reasons.append(f"{len(external_ips)} unique external IPs contacted")

    return (len(reasons) > 0, reasons)


def main():
    parser = argparse.ArgumentParser(description="Triage rotated PCAPs: keep the suspicious, delete the boring")
    parser.add_argument("captures_dir", help="Directory containing rotated .pcap files")
    parser.add_argument("--dry-run", action="store_true", help="Show what would be deleted, without deleting")
    args = parser.parse_args()

    captures_dir = Path(args.captures_dir)
    pcap_files = sorted(captures_dir.glob("*.pcap"))

    if not pcap_files:
        print(f"No .pcap files found in {captures_dir}")
        return

    kept, deleted = 0, 0
    for pcap in pcap_files:
        keep, reasons = evaluate_pcap(pcap)
        if keep:
            print(f"KEEP   {pcap.name}  ({'; '.join(reasons)})")
            kept += 1
        else:
            if args.dry_run:
                print(f"WOULD DELETE  {pcap.name}  (nothing flagged)")
            else:
                pcap.unlink()
                print(f"DELETED  {pcap.name}  (nothing flagged)")
            deleted += 1

    print(f"\n{kept} kept, {deleted} {'would be deleted' if args.dry_run else 'deleted'}")


if __name__ == "__main__":
    main()
