#!/usr/bin/env bash
set -euo pipefail

# Run on dmz-web01 (Ubuntu 24.04, single-homed at 10.10.10.10/24 via fw01 10.10.10.1)
mkdir -p /opt/vantage-dmz/certs
cp "$(dirname "${BASH_SOURCE[0]}")/app.py" /opt/vantage-dmz/app.py

if [[ ! -f /opt/vantage-dmz/certs/dmz-web01.crt ]]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
    -keyout /opt/vantage-dmz/certs/dmz-web01.key \
    -out /opt/vantage-dmz/certs/dmz-web01.crt \
    -subj "/CN=dmz-web01.vantage.local"
fi

cat <<'EOF' >/etc/systemd/system/vantage-dmz.service
[Unit]
Description=VANTAGE DMZ Web Portal
After=network-online.target

[Service]
ExecStart=/usr/bin/python3 /opt/vantage-dmz/app.py --bind 10.10.10.10 --port 443 --cert /opt/vantage-dmz/certs/dmz-web01.crt --key /opt/vantage-dmz/certs/dmz-web01.key
Restart=always

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now vantage-dmz.service
echo "[dmz-web01] Service active on https://10.10.10.10:443/healthz"
