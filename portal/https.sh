#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
host=92-243-74-67.sslip.io
app=/etc/lastvn-front
unit=/etc/systemd/system/lastvn-front.service
drop=/etc/systemd/system/xray.service.d/zzz-lastvn-front.conf
config=/usr/local/etc/xray/config.json
[[ $EUID == 0 && -f /etc/lastvn-central-de ]] || { echo DE_ROOT_REQUIRED; exit 1; }
exec 9>/run/lock/lastos-admin.lock
flock -n 9 || { echo LASTOS_BUSY; exit 1; }

rollback(){
    set +e
    systemctl disable --now lastvn-front.service
    rm -f "$unit" "$drop"
    systemctl daemon-reload
    systemctl restart xray || { echo CHECK_XRAY_SERVICE; return 1; }
    rm -f "$app"/{front.cfg,front.py,https.sh}
    rmdir "$app"
    echo FRONT_REMOVED
}
if [[ ${1:-} == rollback ]]; then
    [[ -f $app/https.sh && -f $unit && -f $drop ]] || exit 1
    rollback
    exit
fi
probe(){
    local url=https://$host:$1
    local opts=(--noproxy '*' -fsS --max-time 8 --resolve "$host:$1:127.0.0.1")
    if [[ -f /etc/nginx/conf.d/lastvn-domain.conf ]]; then
        [[ $(curl "${opts[@]}" "$url/" -o /dev/null -w '%{redirect_url}') == https://lastvn.ru/ ]] || return 1
    else
        curl "${opts[@]}" "$url/" | grep -F 'id="enter"' >/dev/null || return 1
    fi
    curl "${opts[@]}" "$url/account/" -H "Origin: https://$host" -H 'Content-Type: application/json' -d '{"op":"me"}' |
        python3 -c 'import json,sys;sys.exit(json.load(sys.stdin).get("screen")!="login")'
}
probe 19443 || { echo INSTALL_PORTAL_FIRST; exit 1; }
if probe 443 2>/dev/null; then echo DE_HTTPS_OK; exit; fi
[[ ! -e $app && ! -e $unit && ! -e $drop ]] || { echo CHECK_EXISTING_FRONT; exit 1; }
systemctl is-active --quiet xray
systemctl show xray -p ExecStart --value | grep -F '/usr/local/bin/xray run -c' >/dev/null
systemctl cat xray | grep -F 'LoadCredential=config.json:/usr/local/etc/xray/config.json' >/dev/null
ss -Hltpn 'sport = :443' | grep -F '"xray"' >/dev/null || { echo UNKNOWN_443_OWNER; exit 1; }
[[ -z $(ss -Hltn 'sport = :29443') ]] || { echo LOCAL_PORT_BUSY; exit 1; }
(
    umask 077
    tmp=$(mktemp -d /run/lastvn-check.XXXXXXXX)
    trap 'rm -f "$tmp/config.json"; rmdir "$tmp"' EXIT
    python3 -B - "$config" "$tmp/config.json" <<'PY'
import json,sys
from front import adapt,Path
Path(sys.argv[2]).write_text(json.dumps(adapt(json.loads(Path(sys.argv[1]).read_bytes()))))
PY
    /usr/local/bin/xray run -test -c "$tmp/config.json" >/dev/null
)
if [[ ! -x /usr/sbin/haproxy ]]; then
    apt-get update -qq
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --no-remove haproxy
fi
/usr/sbin/haproxy -c -f front.cfg
install -d -m755 "$app" "$(dirname "$drop")"
trap 'status=$?; trap - EXIT; rollback; exit "$status"' EXIT
trap 'exit 1' INT TERM
install -m644 front.cfg front.py https.sh "$app/"
install -m644 lastvn-front.service "$unit"
install -m644 front.conf "$drop"
systemctl daemon-reload
systemctl restart xray
systemctl enable --now lastvn-front.service
sleep 2
systemctl is-active --quiet xray
systemctl is-active --quiet lastvn-front
ss -Hltpn 'sport = :29443' | grep -F '"xray"' >/dev/null
probe 443
trap - EXIT INT TERM
echo "DE_HTTPS_OK https://$host/"
