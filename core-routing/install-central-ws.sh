#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
test -f /usr/local/etc/xray/lastvn.tokens
install -m755 ../lastos-subscriptions.py /usr/local/sbin/.lastos-subscriptions.new
mv /usr/local/sbin/{.lastos-subscriptions.new,lastos-subscriptions}
install -m755 central-ws.py /usr/local/sbin/lastvn-central-ws
cat > /etc/systemd/system/lastvn-central-ws.service <<'UNIT'
[Unit]
Description=Sync LastVN direct node accounts from NL
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/lastvn-central-ws
UNIT
cat > /etc/systemd/system/lastvn-central-ws.timer <<'UNIT'
[Unit]
Description=Refresh LastVN direct node accounts
[Timer]
OnBootSec=15s
OnUnitInactiveSec=1min
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload
systemctl restart lastvn-subscription
systemctl enable --now lastvn-central-ws.timer
systemctl start lastvn-central-ws.service
