#!/usr/bin/env bash
set -euo pipefail

# Run on fw01 to export matched [VANTAGE-ALLOW/DENY] logs and capture targeted interface traces.
RUN_ID="${1:-run-live}"
OUT_DIR="${2:-/tmp/vantage-fw-${RUN_ID}}"
mkdir -p "$OUT_DIR"

echo "[fw01] Exporting VANTAGE kernel firewall records..."
journalctl -k --since "15 minutes ago" --no-pager | grep "VANTAGE-" > "${OUT_DIR}/fw-flows.log" || true

# Optional short tcpdump snapshot (10 seconds per interface) if tcpdump is installed
if command -v tcpdump >/dev/null 2>&1; then
  for iface in eth0-ext eth1-dmz eth2-corp eth3-tier0; do
    timeout 5 tcpdump -i "$iface" -nn -c 25 -w "${OUT_DIR}/${iface}.pcap" 2>/dev/null || true
  done
fi

echo "[fw01] Exported firewall log & packet captures to ${OUT_DIR}"
