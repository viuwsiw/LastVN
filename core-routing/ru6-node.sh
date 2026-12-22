#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
role=$1
state=/etc/lastvn-ru6
iface=lv-ru6
case "$role" in
  nl) addr=2a0b:4140:8dd6::2 ;;
  de) addr=2a0b:4140:4009::2 ;;
  ru) addr=2a14:a084:20ad::2 ;;
  *) exit 2 ;;
esac
ip -6 -o addr | grep -F " $addr/" >/dev/null
install -d -m700 "$state"
case "$2" in
  key)
    if ! /usr/bin/python3 -c 'import aiohttp' 2>/dev/null || ! command -v wg-quick >/dev/null; then
      apt-get update >&2
      apt-get install -y python3-aiohttp wireguard-tools >&2
    fi
    if [[ ! -s $state/key ]]; then
      umask 077
      wg genkey > "$state/key.new"
      mv "$state/key.new" "$state/key"
    fi
    wg pubkey < "$state/key"
    exit ;;
  up) ;;
  *) exit 2 ;;
esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/nodes.json"
python3 ru6.py "$role" "$tmp/nodes.json" "$tmp/out" < "$state/key"
conf="$tmp/out/$iface.conf"
if [[ $role != ru ]]; then
  sed -i '/^MTU =/a ListenPort = 51877' "$conf"
  sed -i 's/^Endpoint = .*/Endpoint = 127.0.0.1:51878/' "$conf"
fi
# Accept WireGuard UDP only from the local WebSocket bridge.
for fw in iptables ip6tables; do
  sed -i "/^MTU =/a PostUp = $fw -w -I INPUT ! -i lo -p udp --dport 51877 -j DROP\nPostDown = $fw -w -D INPUT ! -i lo -p udp --dport 51877 -j DROP" "$conf"
done
if [[ -f /etc/wireguard/$iface.conf ]] && ! cmp -s "$conf" "/etc/wireguard/$iface.conf"; then
  echo "Existing $iface configuration differs" >&2; exit 1
fi
install -d -m700 /etc/wireguard
install -m600 "$conf" "/etc/wireguard/$iface.conf"
install -m755 ru6-ws.py /usr/local/sbin/lastvn-ru6-ws
cat > /etc/systemd/system/lastvn-ru6-ws.service <<EOF
[Unit]
After=network-online.target wg-quick@$iface.service
Requires=wg-quick@$iface.service
[Service]
DynamicUser=yes
ExecStart=/usr/bin/python3 /usr/local/sbin/lastvn-ru6-ws $role
Restart=always
RestartSec=2
[Install]
WantedBy=multi-user.target
EOF
if [[ $role == ru ]]; then
  install -m600 "$tmp/out/xray.json" "$state/egress.json"
  xray=/usr/local/bin/xray
  assets=/usr/local/share/xray
  if [[ ! -x $xray ]]; then xray=/usr/local/lib/lastvn-direct/xray; assets=/usr/local/lib/lastvn-direct; fi
  XRAY_LOCATION_ASSET="$assets" "$xray" run -test -c "$state/egress.json"
  cat > /etc/systemd/system/lastvn-ru6-egress.service <<EOF
[Unit]
After=wg-quick@$iface.service
Requires=wg-quick@$iface.service
[Service]
DynamicUser=yes
Environment=XRAY_LOCATION_ASSET=$assets
LoadCredential=egress.json:$state/egress.json
ExecStart=$xray run -c %d/egress.json
Restart=on-failure
[Install]
WantedBy=multi-user.target
EOF
  f=/etc/nginx/conf.d/lastvn-direct-ws.conf
  if ! grep -Fq 'location = /lastvn-wg6 {' "$f"; then
    cp -p "$f" "$tmp/nginx.orig"
    python3 - "$f" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1])
s=p.read_text()
anchor='    location / { return 404; }'
assert s.count(anchor)==1
p.write_text(s.replace(anchor, """    location = /lastvn-wg6 {
        allow 2a0b:4140:8dd6::2;
        allow 2a0b:4140:4009::2;
        deny all;
        proxy_pass http://127.0.0.1:19451;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_buffering off;
        proxy_read_timeout 120s;
    }
""" + anchor))
PY
    if ! nginx -t || ! systemctl reload nginx; then cp -p "$tmp/nginx.orig" "$f"; exit 1; fi
  fi
fi
systemctl daemon-reload
systemctl enable --now "wg-quick@$iface" lastvn-ru6-ws
if [[ $role == ru ]]; then systemctl enable --now lastvn-ru6-egress; fi
