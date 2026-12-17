#!/usr/bin/env bash
set -euo pipefail

MODE="${1:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "$MODE" != "baseline" && "$MODE" != "hardened" ]]; then
  echo "Usage: sudo $0 <baseline|hardened>" >&2
  exit 1
fi

CONF="${SCRIPT_DIR}/nftables-${MODE}.conf"

# Ensure Layer-3 forwarding is enabled persistently for fw01
sysctl -w net.ipv4.ip_forward=1 >/dev/null

# Validate syntax before touching active ruleset
nft -c -f "$CONF"
nft -f "$CONF"

mkdir -p /var/lib/vantage
echo "${MODE}" > /var/lib/vantage/active_fw_policy
echo "[fw01] Applied VANTAGE firewall policy: ${MODE} (${CONF})"
nft list ruleset | head -n 20
