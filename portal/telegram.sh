#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID == 0 && -f /etc/lastvn-central-de && -f /opt/lastvn-portal/portal.py ]] || { echo DE_PORTAL_REQUIRED; exit 1; }
conf=/etc/lastvn-telegram
drop=/etc/systemd/system/lastvn-portal.service.d/99-telegram.conf
install -d -m755 "$conf" "$(dirname "$drop")"
python3 -B setup_bot.py token
printf '[Service]\nLoadCredential=bot.token:%s/bot.token\n' "$conf" > "$drop"
systemctl daemon-reload
bash update.sh
python3 -B setup_bot.py admin
