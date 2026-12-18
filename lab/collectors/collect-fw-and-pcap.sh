#!/usr/bin/env bash
set -euo pipefail

# Run on fw01 to export matched [VANTAGE-ALLOW/DENY] logs, capture targeted interface traces,
# and emit pcap-summary.json for direct consumption by `vantage ingest`.
RUN_ID="${1:-run-live}"
OUT_DIR="${2:-/tmp/vantage-fw-${RUN_ID}}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PCAP_TXT_DIR="${OUT_DIR}/pcap_txt"
mkdir -p "$OUT_DIR" "$PCAP_TXT_DIR"

echo "[fw01] Exporting VANTAGE kernel firewall records..."
journalctl -k --since "15 minutes ago" --no-pager | grep "VANTAGE-" > "${OUT_DIR}/fw-flows.log" || true

# Capture short per-interface packet snapshots and decode headers for pcap-summary.json
if command -v tcpdump >/dev/null 2>&1; then
  for iface in eth0-ext eth1-dmz eth2-corp eth3-tier0 eth4-mgmt; do
    pcap_file="${OUT_DIR}/${iface}.pcap"
    timeout 5 tcpdump -i "$iface" -nn -c 50 -w "$pcap_file" 2>/dev/null || true
    if [[ -s "$pcap_file" ]]; then
      tcpdump -nn -q -r "$pcap_file" > "${PCAP_TXT_DIR}/${iface}.txt" 2>/dev/null || true
    fi
  done
fi

if command -v python3 >/dev/null 2>&1; then
  python3 "${SCRIPT_DIR}/summarize_pcap.py" \
    --fw-log "${OUT_DIR}/fw-flows.log" \
    --pcap-txt-dir "$PCAP_TXT_DIR" \
    --out "${OUT_DIR}/pcap-summary.json"
fi

echo "[fw01] Exported firewall log, packet captures, and pcap-summary.json to ${OUT_DIR}"
