#!/usr/bin/env bash
set -euo pipefail

# Run on ext-client (198.51.100.20/24) to verify external reachability to dmz-web01 (T-07)
RUN_ID="${1:-run-live}"
OUT_FILE="${2:-/tmp/ext-probes-${RUN_ID}.json}"

echo "[ext-client] Testing External -> DMZ HTTPS (T-07)..."
curl -sk --max-time 3 https://10.10.10.10/healthz
echo ""

# If the vantage repo is staged locally on ext-client, also emit structured probe JSON:
if command -v python3 >/dev/null 2>&1 && [[ -d "/opt/vantage" ]]; then
  PYTHONPATH=/opt/vantage/src python3 -m vantage.cli probe \
    --run-id "$RUN_ID" \
    --source ext-client \
    --out "$OUT_FILE"
fi
