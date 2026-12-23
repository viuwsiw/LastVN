#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
app=/opt/lastvn-portal
[[ $EUID == 0 && -f /etc/lastvn-central-de && -f $app/portal.py ]] || { echo DE_PORTAL_REQUIRED; exit 1; }
exec 9>/run/lock/lastos-admin.lock
flock -n 9 || exit 1
python3 -B -c 'import auth_box'
python3 -B build.py
python3 -B test.py >/dev/null
backup=$(mktemp -d /root/lastvn-web.XXXXXXXX)
sub=/usr/local/sbin/lastos-subscriptions
cp -p "$sub" "$backup/lastos-subscriptions"
python3 -B -c 'import install as i; i.upgrade(i.SUB.read_text())'
files=(portal.py network_quality.py invitations.py session_risk.py telegram_login.py visits.py auth_box.py postbox.py delivery.py health.py sync.py monitor.py vpn_sessions.py telegram_bot.py live_admin.py domain_stats.py bot_approval.py manager.py policy.html favicon.ico index.html)
for file in "${files[@]}"; do
    if [[ -f $app/$file ]]; then cp -p "$app/$file" "$backup/"; fi
done
rollback(){
    trap - EXIT INT TERM
    for file in "${files[@]}"; do
        if [[ -f $backup/$file ]]; then cp -p "$backup/$file" "$app/"; fi
    done
    cp -p "$backup/lastos-subscriptions" "$sub"
    systemctl restart lastvn-subscription
    systemctl restart lastvn-data lastvn-portal
    echo PORTAL_UPDATE_ROLLED_BACK
}
if [[ ! -s $app/city.mmdb || ! -d $app/maxminddb ]]; then
    python3 -B -c 'import geo_data,install; geo_data.install(install.APP)'
fi
trap rollback EXIT
trap 'exit 1' INT TERM
for file in "${files[@]}"; do
    install -m644 "$file" "$app/.$file.new"
    mv "$app/.$file.new" "$app/$file"
done
python3 -B -c 'import install as i; i.save(i.SUB,i.upgrade(i.SUB.read_text()))'
systemctl restart lastvn-subscription
systemctl restart lastvn-data lastvn-portal
host=92-243-74-67.sslip.io
for i in {1..15}; do
    [[ -S /run/lastvn-portal/http.sock && -S /run/lastvn-subscription/http.sock ]] && break
    sleep 1
done
opts=(--noproxy '*' -fsS --max-time 8 --resolve "$host:19443:127.0.0.1")
if [[ -f /etc/nginx/conf.d/lastvn-domain.conf ]]; then
    curl -fsS --noproxy '*' --max-time 8 --resolve lastvn.ru:443:127.0.0.1 https://lastvn.ru/ | grep -F 'class="nodes glass"' >/dev/null
else
    curl "${opts[@]}" "https://$host:19443/" | grep -F 'class="nodes glass"' >/dev/null
fi
curl "${opts[@]}" "https://$host:19443/account/" -H "Origin: https://$host" -H 'Content-Type: application/json' -d '{"op":"status"}' |
 python3 -c 'import json,sys; data=json.load(sys.stdin); print(data); sys.exit(set(data)!={"ru","de","mail"})'
python3 -B -c 'import install; install.check_profiles()'
trap - EXIT INT TERM
echo DE_WEB_UPDATED "$backup"
