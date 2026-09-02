#!/usr/bin/env bash
#
# capture_rotate.sh
#
# Continuously captures traffic in rotating PCAP files capped at ~200MB
# each, so a long-running capture doesn't fill your disk. Old files are
# only deleted by pcap_triage.py (run separately/on a schedule) once
# they've been checked for "relevant" traffic and found boring.
#
# Usage:
#   sudo ./capture_rotate.sh <interface> <output_dir>
#
# Example:
#   sudo ./capture_rotate.sh eth0 /home/youruser/home_soc/network_analyzer/captures
#
# Notes:
#   - tcpdump's -C is in units of 1,000,000 bytes (not MiB), so 200 here
#     is ~190MiB actual files - close enough for "max 200MB".
#   - -W 0 means unlimited number of rotated files (rotation by size only,
#     no ring-buffer overwrite) - pcap_triage.py is what actually deletes
#     old/boring files, not tcpdump itself.
#   - Filenames get a timestamp so files sort chronologically and don't
#     collide across restarts.
#   - -G 3600 combined with -C 200 rotates when EITHER limit is hit first
#     (every hour, or every 200MB, whichever comes first) - this is what
#     enables the strftime timestamp in the filename to work correctly
#     alongside size-based rotation.
#   - No -W flag: tcpdump keeps rotating indefinitely with no file-count
#     cap. Cleanup of old/boring files is handled separately by
#     pcap_triage.py, not by tcpdump itself.

set -euo pipefail

IFACE="${1:?Usage: $0 <interface> <output_dir>}"
OUTDIR="${2:?Usage: $0 <interface> <output_dir>}"

mkdir -p "$OUTDIR"

echo "Starting rotating capture on $IFACE -> $OUTDIR (200MB per file)"
echo "Press Ctrl+C to stop."

sudo tcpdump -i "$IFACE" \
    -C 200 \
    -G 3600 \
    -w "$OUTDIR/capture_%Y%m%d_%H%M%S.pcap" \
    -Z "$(whoami)"
