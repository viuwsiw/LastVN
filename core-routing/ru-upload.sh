#!/usr/bin/env bash
set -euo pipefail
umask 077
ru=193.233.250.22
nl=213.108.21.54
port=19443
name=lastvn-ru-upload
dir=/etc/$name
units=/etc/systemd/system
role=${1:-}
destination=10.203.47.2:$port
bind=$ru
if [[ $role == subscriptions-de ]]; then
  role=sub-de
  name=lastvn-sub-de
  bind=92.243.74.67
  port=19445
  destination=$nl:443
elif [[ $role == subscriptions-ru ]]; then
  role=ru
  name=lastvn-sub-upload
  port=19444
  destination=10.203.47.2:443
fi
[[ $EUID == 0 && ( $role == nl || $role == ru || $role == sub-de ) ]] || { echo "Usage: sudo bash $0 nl|ru|subscriptions-ru|subscriptions-de" >&2; exit 1; }
exec 9>/run/$name.lock
flock -x 9
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

if [[ $role == ru || $role == sub-de ]]; then
  proxy=/usr/lib/systemd/systemd-socket-proxyd
  [[ -x $proxy ]] || proxy=/lib/systemd/systemd-socket-proxyd
  [[ -x $proxy ]]
  if [[ $role == ru ]]; then ip route get 10.203.47.2 | grep -qw lv-ru; fi
  cat > "$tmp/$name.socket" <<EOF
[Unit]
Description=LastVN $role XHTTP listener
After=network-online.target
Wants=network-online.target
[Socket]
ListenStream=$bind:$port
[Install]
WantedBy=sockets.target
EOF
  cat > "$tmp/$name.service" <<EOF
[Unit]
Description=Forward LastVN connections to the NL XHTTP listener
[Service]
ExecStart=$proxy $destination
DynamicUser=yes
NoNewPrivileges=yes
EOF
  install -m644 "$tmp/$name.socket" "$tmp/$name.service" "$units/"
  systemctl daemon-reload
  systemctl enable --now "$name.socket"
  exit
fi

xray=/usr/local/bin/xray
install -d -m700 "$dir"
config=$dir/config.json
if [[ ! -s $config ]]; then
  jq -e --arg uuid "$(cat /proc/sys/kernel/random/uuid)" --arg path "/$(openssl rand -hex 16)" --argjson port "$port" '
    first(.inbounds[].streamSettings.realitySettings? | select(.privateKey? and (.serverNames|length)>0)) as $r |
    {inbounds:[{listen:"0.0.0.0",port:$port,protocol:"vless",settings:{clients:[{id:$uuid}],decryption:"none"},
      streamSettings:{network:"xhttp",security:"reality",realitySettings:$r,xhttpSettings:{path:$path,mode:"auto"}}}],
     outbounds:[{protocol:"freedom",settings:{targetStrategy:"UseIP",finalRules:[{action:"block",ip:["geoip:private","193.233.250.22","213.108.21.54"]}]}}]}'     /usr/local/etc/xray/config.json > "$tmp/config.json"
  XRAY_LOCATION_ASSET=/usr/local/share/xray "$xray" run -test -c "$tmp/config.json"
  install -m600 "$tmp/config.json" "$config"
fi

cat > "$tmp/$name.service" <<EOF
[Unit]
Description=LastVN RU-upload NL XHTTP endpoint
After=network-online.target
[Service]
DynamicUser=yes
LoadCredential=config.json:$config
Environment=XRAY_LOCATION_ASSET=/usr/local/share/xray
ExecStart=$xray run -c %d/config.json
Restart=on-failure
NoNewPrivileges=yes
[Install]
WantedBy=multi-user.target
EOF
install -m644 "$tmp/$name.service" "$units/"
systemctl daemon-reload
systemctl enable --now "$name.service"
python3 - "$config" "$nl" "$ru" "$port" <<'PY'
import json
import sys
from pathlib import Path
from urllib.parse import quote, urlencode

config, nl, ru, port = sys.argv[1:]
inbound = json.loads(Path(config).read_text())["inbounds"][0]
stream = inbound["streamSettings"]
path = stream["xhttpSettings"]["path"]
reality = stream["realitySettings"]
sni = reality["serverNames"][0]
sid = reality["shortIds"][0]
state = Path("/usr/local/etc/xray/lastvn.env").read_text().splitlines()
key = next(line.split("=", 1)[1].strip().strip("\"'") for line in state if line.startswith("PUBLIC_KEY="))
download = dict(address=nl, port=int(port), network="xhttp", security="reality",
                realitySettings=dict(serverName=sni, fingerprint="chrome", publicKey=key, shortId=sid),
                xhttpSettings=dict(path=path))
query = urlencode(dict(type="xhttp", security="reality", encryption="none", sni=sni, fp="chrome",
                       pbk=key, sid=sid, path=path, mode="packet-up",
                       extra=json.dumps({"downloadSettings": download}, separators=(",", ":"))))
user = inbound["settings"]["clients"][0]["id"]
print(f"vless://{user}@{ru}:{port}?{query}#" + quote("LastVN | WS (RU-Upload)"))
PY
