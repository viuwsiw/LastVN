#!/usr/bin/env bash
set -euo pipefail

script_dir=$(cd -- "$(dirname -- "$0")" && pwd)
readonly WS_DIR=/etc/lastvn-direct-ws
readonly WS_UNIT=/etc/systemd/system/lastvn-direct-ws.service
readonly WS_NGINX=/etc/nginx/conf.d/lastvn-direct-ws.conf
readonly WS_CERT=/etc/letsencrypt/live/lastvn-direct-ws
XRAY_BIN=/usr/local/bin/xray
assets=/usr/local/share/xray
if [[ ! -x $XRAY_BIN ]]; then
  XRAY_BIN=/usr/local/lib/lastvn-direct/xray
  assets=/usr/local/lib/lastvn-direct
fi
readonly WS_BACKEND=19449
readonly DEFAULT_PORT=19450

die() { printf 'Ошибка: %s\n' "$*" >&2; exit 1; }

show_link() {
  local domain port uuid path
  IFS=$'\t' read -r domain port uuid path < "$WS_DIR/profile.tsv"
  local flag
  case $(cat "$WS_DIR/role") in
    de) flag='%F0%9F%87%A9%F0%9F%87%AA' ;;
    ru) flag='%F0%9F%87%B7%F0%9F%87%BA' ;;
  esac
  printf 'vless://%s@%s:%s?encryption=none&security=tls&sni=%s&type=ws&host=%s&path=%%2F%s#LastVN%%20%%7C%%20%s%%20WebSocket%%20%%E2%%9A%%A1\n' \
    "$uuid" "$domain" "$port" "$domain" "$domain" "${path#/}" "$flag"
}

port_free() {
  [[ -z $(ss -Hltn "sport = :$1") ]] || die "TCP-порт $1 уже занят"
}

open_port() {
  local port=$1
  if command -v ufw >/dev/null && LC_ALL=C ufw status | grep -qx 'Status: active'; then
    ufw allow "$port/tcp"
  elif command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port="$port/tcp"
    firewall-cmd --reload
  fi
}

write_xray() {
  local uuid=$1 path=$2
  jq -n --arg uuid "$uuid" --arg path "$path" --argjson port "$WS_BACKEND" '
    {
      log: {loglevel: "warning"},
      inbounds: [{
        listen: "127.0.0.1", port: $port, protocol: "vless",
        settings: {clients: [{id: $uuid}], decryption: "none"},
        streamSettings: {network: "ws", wsSettings: {path: $path}}
      }],
      outbounds: [{tag: "direct", protocol: "freedom"}, {tag: "block", protocol: "blackhole"}],
      routing: {domainStrategy: "IPOnDemand", rules: [
        {type: "field", ip: ["geoip:private"], outboundTag: "block"}
      ]}
    }' > "$WS_DIR/config.json"
}

show_subscription() {
  local domain port rest
  IFS=$'\t' read -r domain port rest < "$WS_DIR/profile.tsv"
  printf 'Подписка: https://%s:%s/sub/%s\n' "$domain" "$port" "$(cat "$WS_DIR/sub-token")"
}

write_nginx() {
  local domain=$1 port=$2 path=$3
  cat > "$WS_NGINX" <<NGINX
server {
    listen $port ssl;
    listen [::]:$port ssl;
    server_name $domain;
    ssl_certificate $WS_CERT/fullchain.pem;
    ssl_certificate_key $WS_CERT/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    server_tokens off;

    location = /sub/$(cat "$WS_DIR/sub-token") {
        access_log off;
        default_type text/plain;
        add_header Cache-Control "private, no-store";
        return 200 "$(show_link | base64 -w0)";
    }

    location = $path {
        proxy_pass http://127.0.0.1:$WS_BACKEND;
        proxy_buffer_size 16k;
        proxy_buffers 4 16k;
        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_buffering off;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }

    location / { return 404; }
}
NGINX
}

rollback() {
  local rc=$?
  if (( rc != 0 )); then
    systemctl disable --now lastvn-direct-ws.service >/dev/null 2>&1 || true
    rm -f "$WS_UNIT" "$WS_NGINX" "$WS_DIR/config.json" "$WS_DIR/profile.tsv" "$WS_DIR/role" "$WS_DIR/sub-token"
    rmdir "$WS_DIR" 2>/dev/null || true
    systemctl daemon-reload || true
    nginx -t && systemctl reload nginx || true
  fi
}

install_ws() {
  local role=${1:-auto}
  if (( $# )); then shift; fi
  if [[ $role == auto ]]; then
    case "$(ip -o -4 addr show)" in
      *" 92.243.74.67/"*) role=de ;;
      *" 193.233.250.22/"*) role=ru ;;
      *) die "Запусти установку на немецком или российском VPS" ;;
    esac
  fi
  local domain=${1:-} port=${2:-$DEFAULT_PORT}
  local ip
  case $role in
    de) ip=92.243.74.67 ;;
    ru) ip=193.233.250.22 ;;
    *) die "выбери узел de или ru" ;;
  esac
  ip -4 -o addr show | awk '{print $4}' | cut -d/ -f1 | grep -Fx "$ip" >/dev/null || die "Этот VPS не имеет адреса $ip"
  exec 9>/run/lastvn-direct-ws.lock
  flock -x 9
  local arch digest uuid path current_domain current_port
  [[ ! -f $WS_DIR/profile.tsv ]] || {
    IFS=$'\t' read -r current_domain current_port _ < "$WS_DIR/profile.tsv"
    [[ -z $domain || $domain == "$current_domain" ]] || die "профиль уже установлен для $current_domain"
    [[ $# -lt 2 || $port == "$current_port" ]] || die "профиль уже установлен на порту $current_port"
    systemctl is-active --quiet nginx && systemctl is-active --quiet lastvn-direct-ws || die "Проверь службы узла"
    python3 "$script_dir/verify-direct.py" "$XRAY_BIN"
    show_subscription
    show_link
    return
  }
  [[ ! -e $WS_DIR && ! -e $WS_UNIT && ! -e $WS_NGINX ]] || die "найдены файлы предыдущей установки LastVN WS"
  if ! command -v jq >/dev/null || ! command -v nginx >/dev/null || ! command -v unzip >/dev/null || ! command -v certbot >/dev/null; then
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y jq nginx unzip certbot python3-certbot-nginx openssl curl
  fi
  if [[ ! -x $XRAY_BIN || ! -s $assets/geoip.dat ]]; then
    case $(uname -m) in
      x86_64) arch=64; digest=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82 ;;
      aarch64) arch=arm64-v8a; digest=64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be ;;
      *) die "Неподдерживаемая архитектура" ;;
    esac
    local tmp
    tmp=$(mktemp -d)
    trap "rm -rf -- '$tmp'" EXIT
    curl -fLsS --retry 2 "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-$arch.zip" -o "$tmp/release.zip"
    echo "$digest  $tmp/release.zip" | sha256sum -c -
    unzip -q "$tmp/release.zip" xray geoip.dat -d "$tmp"
    mkdir -p "$assets"
    if [[ ! -s $assets/geoip.dat ]]; then
      local staged
      staged=$(mktemp "$assets/.geoip.XXXXXXXX")
      install -m644 "$tmp/geoip.dat" "$staged"
      mv -fT "$staged" "$assets/geoip.dat"
    fi
    if [[ ! -x $XRAY_BIN ]]; then install -m755 "$tmp/xray" "$XRAY_BIN"; fi
    rm -rf -- "$tmp"
    trap - EXIT
  fi
  systemctl enable --now nginx
  domain=${domain:-${ip//./-}.sslip.io}
  [[ ${#domain} -le 253 && $domain =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$ ]] \
    || die "укажи домен в нижнем регистре, без https://"
  [[ $port =~ ^[1-9][0-9]{0,4}$ && $port -le 65535 && $port != 80 && $port != "$WS_BACKEND" ]] \
    || die "неверный порт TLS"
  port_free "$port"
  port_free "$WS_BACKEND"
  nginx -t

  if ! command -v certbot >/dev/null || ! certbot plugins 2>/dev/null | grep -xF '* nginx' >/dev/null; then
    command -v apt-get >/dev/null || die "установи certbot с плагином nginx"
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y certbot python3-certbot-nginx
  fi
  open_port 80
  certbot certonly --nginx --cert-name lastvn-direct-ws -d "$domain" --keep-until-expiring \
    --agree-tos --register-unsafely-without-email --non-interactive --deploy-hook 'systemctl reload nginx'
  [[ -r $WS_CERT/fullchain.pem && -r $WS_CERT/privkey.pem ]] || die "сертификат не найден в $WS_CERT"

  umask 077
  uuid=$("$XRAY_BIN" uuid)
  path="/$(openssl rand -hex 12)"
  mkdir "$WS_DIR"
  trap rollback EXIT
  write_xray "$uuid" "$path"
  XRAY_LOCATION_ASSET="$assets" "$XRAY_BIN" run -test -c "$WS_DIR/config.json"
  cat > "$WS_UNIT" <<UNIT
[Unit]
Description=LastVN VLESS WebSocket
After=network.target

[Service]
Type=exec
DynamicUser=true
LoadCredential=config.json:$WS_DIR/config.json
Environment=XRAY_LOCATION_ASSET=$assets
CPUWeight=1000
LimitNOFILE=1048576
ExecStart=$XRAY_BIN run -c %d/config.json
Restart=on-failure

[Install]
WantedBy=multi-user.target
UNIT
  chmod 644 "$WS_UNIT"
  systemctl daemon-reload
  systemctl enable --now lastvn-direct-ws.service

  printf '%s\n' "$role" > "$WS_DIR/role"
  printf '%s\t%s\t%s\t%s\n' "$domain" "$port" "$uuid" "$path" > "$WS_DIR/profile.tsv"
  openssl rand -hex 24 > "$WS_DIR/sub-token"
  write_nginx "$domain" "$port" "$path"
  nginx -t
  systemctl reload nginx
  open_port "$port"
  if [[ $role == de ]]; then
    bash "$script_dir/../lastvn.sh" network-profile > /etc/sysctl.d/99-lastvn-direct.conf
    modprobe tcp_bbr 2>/dev/null || true
    sysctl -p /etc/sysctl.d/99-lastvn-direct.conf
    systemctl set-property nginx.service CPUWeight=1000 CPUQuota=
  fi
  trap - EXIT
  python3 "$script_dir/verify-direct.py" "$XRAY_BIN"
  show_subscription
  show_link
}

[[ $EUID -eq 0 ]] || die "запусти через sudo или под root"
case ${1:-} in
  install) shift; [[ $# -le 3 ]] || die "использование: $0 install de|ru [домен] [порт]"; install_ws "$@" ;;
  link) [[ -r $WS_DIR/profile.tsv ]] || die "сначала выполни install"; show_link ;;
  *) printf 'Использование: %s install de|ru [домен] [порт] | link\n' "$0"; exit 2 ;;
esac
