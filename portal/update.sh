#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
app=/opt/lastvn-portal
[[ $EUID == 0 && -f /etc/lastvn-central-de && -f $app/portal.py ]] || { echo DE_PORTAL_REQUIRED; exit 1; }
exec 9>/run/lock/lastos-admin.lock
flock -n 9 || exit 1
python3 -B build.py
python3 -B test.py
backup=$(mktemp -d /root/lastvn-web.XXXXXXXX)
files=(portal.py postbox.py delivery.py health.py index.html)
for file in "${files[@]}"; do
    if [[ -f $app/$file ]]; then cp -p "$app/$file" "$backup/"; fi
done
rollback(){
    trap - EXIT INT TERM
    cp -p "$backup/"* "$app/"
    systemctl restart lastvn-portal
    echo PORTAL_UPDATE_ROLLED_BACK
}
trap rollback EXIT
trap 'exit 1' INT TERM
for file in "${files[@]}"; do
    install -m644 "$file" "$app/.$file.new"
    mv "$app/.$file.new" "$app/$file"
done
systemctl restart lastvn-portal
host=92-243-74-67.sslip.io
for i in {1..15}; do
    [[ -S /run/lastvn-portal/http.sock ]] && break
    sleep 1
done
opts=(--noproxy '*' -fsS --max-time 8 --resolve "$host:19443:127.0.0.1")
curl "${opts[@]}" "https://$host:19443/" | grep -F 'class="nodes glass"' >/dev/null
curl "${opts[@]}" "https://$host:19443/account/" -H "Origin: https://$host" -H 'Content-Type: application/json' -d '{"op":"status"}' |
 python3 -c 'import json,sys; data=json.load(sys.stdin); print(data); sys.exit(set(data)!={"ru","de"})'
trap - EXIT INT TERM
echo DE_WEB_UPDATED "$backup"
python3 -IB "$app/delivery.py"
