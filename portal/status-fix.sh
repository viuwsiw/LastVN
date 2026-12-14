#!/bin/bash
# Existing DE portal only. Do not start a second bot or change VPN services.
set -euo pipefail
umask 077
export PATH=/usr/local/bin:/usr/bin:/bin
cd "$(dirname "$0")"
app=/opt/lastvn-portal
python3 -IB build.py
echo 'd7674b96c8bb39ce1e0adf228add1cf3d49d0c574b16d4e4777bbc8ee9dfa660  index.html' | sha256sum -c -
python3 -IB -c 'from pathlib import Path
for name in ("portal.py","health.py"):compile(Path(name).read_bytes(),name,"exec")'
if [[ ${1:-} == check ]]; then echo BUILD_OK; exit; fi
[[ $EUID == 0 && -f /etc/lastvn-central-de && -S /run/lastvn-portal/http.sock ]] || { echo DE_PORTAL_REQUIRED; exit 1; }
exec 9>/run/lock/lastos-admin.lock
flock -n 9
files=(health.py portal.py index.html)
probe(){
    local opt=(-q --noproxy '*' -fsS --max-time 5 --resolve lastvn.ru:443:127.0.0.1)
    curl "${opt[@]}" https://lastvn.ru/ | cmp - index.html || return 1
    for op in status auth_key me; do
        curl "${opt[@]}" https://lastvn.ru/account/ -H 'Origin: https://lastvn.ru' -H 'Content-Type: application/json' \
        --data "{\"op\":\"$op\",\"detail\":\"auth\"}" |
        python3 -I -c 'import json,sys
d=json.load(sys.stdin)
op=sys.argv[1]
if op=="status":
    print("AUTH",d.get("auth"),"DE",d.get("de"),"RU",d.get("ru"),"MAIL",d.get("mail"))
    sys.exit(d.get("auth") is not True)
if op=="auth_key":sys.exit(not(d.get("kid") and d.get("public")))
sys.exit(d.get("screen")!="login")' "$op" || return 1
    done
}
if cmp -s portal.py "$app/portal.py" && cmp -s index.html "$app/index.html" && cmp -s health.py "$app/health.py"; then
    probe
    echo STATUS_FIX_ALREADY_APPLIED
    exit
fi
(cd "$app" && sha256sum -c - <<'HASH'
a5324c1003f7bdb0c6c48e8cc2273e56b80bfdd7f2c1e0f239a801a8c332d1d6  portal.py
a9197fe3804b1af20a5e915d55d80a28a3ab71e0ba2277ba0b563aff84576a96  health.py
3ac3e41a4909a98cc91dfa0fa1ac6f02818ddf6d7a38f442ef4ebe4a1cab952b  index.html
HASH
) || { echo VERSION_MISMATCH_NO_CHANGES; exit 1; }
backup=$(mktemp -d /root/lastvn-status.XXXXXXXX)
for f in "${files[@]}"; do cp -p "$app/$f" "$backup/"; done
echo "BACKUP $backup"
rollback(){
    trap - EXIT INT TERM
    for f in "${files[@]}"; do cp -p "$backup/$f" "$app/.$f.rollback"; mv -f "$app/.$f.rollback" "$app/$f"; done
    systemctl restart lastvn-portal
    echo STATUS_FIX_ROLLED_BACK
}
trap rollback EXIT
trap 'exit 1' INT TERM
for f in "${files[@]}"; do
    install -m 644 "$f" "$app/.$f.next"
    mv -f "$app/.$f.next" "$app/$f"
done
systemctl restart lastvn-portal
for i in {1..15}; do
    sleep 1
    if [[ -S /run/lastvn-portal/http.sock ]] && systemctl is-active --quiet lastvn-portal && probe; then
        trap - EXIT INT TERM
        echo DE_STATUS_FIX_OK
        exit
    fi
done
exit 1
