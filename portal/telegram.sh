#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID == 0 && -f /etc/lastvn-central-de && -f /opt/lastvn-portal/portal.py ]] || { echo DE_PORTAL_REQUIRED; exit 1; }
conf=/etc/lastvn-telegram
drop=/etc/systemd/system/lastvn-portal.service.d/99-telegram.conf
install -d -m755 "$conf" "$(dirname "$drop")"
for bin in lastos-admin lastos-limits; do
    [[ -x /usr/local/sbin/$bin ]] || { echo "Missing $bin"; exit 1; }
done
python3 -B test_manager.py >/dev/null
if [[ ! -s $conf/bot.token || ${1:-} == --token ]]; then
    python3 -B setup_bot.py token
fi
printf '[Service]\nLoadCredential=bot.token:%s/bot.token\n' "$conf" > "$drop"
systemctl daemon-reload
bash update.sh
install -m644 manager_service.py /opt/lastvn-portal/
install -m644 lastvn-manager.socket lastvn-manager.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now lastvn-manager.socket
systemctl restart lastvn-manager.service
systemctl is-active lastvn-manager.socket lastvn-manager.service lastvn-portal
python3 -B setup_bot.py admin
bash check_buttons.sh
