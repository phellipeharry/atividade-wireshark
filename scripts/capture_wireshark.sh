#!/usr/bin/env bash
set -euo pipefail

IFACE="${1:-wlan0}"
OUT_FILE="${2:-capture_offgrid_11434.pcap}"
DURATION="${3:-60}"

echo "Iniciando captura tshark na interface '${IFACE}' por ${DURATION}s..."
tshark -i "${IFACE}" -a "duration:${DURATION}" -F pcap -w "${OUT_FILE}" -f "port 11434 or icmp"
python3 scripts/analyze_pcap.py "${OUT_FILE}" --lan-cidr 192.168.100.0/24
