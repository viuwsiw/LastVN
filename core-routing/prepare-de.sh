#!/usr/bin/env bash
# Run from the checkout on NL while NL is still authoritative.
set -euo pipefail
cd "$(dirname "$0")"
ip -o -4 addr | grep -q ' 213\.108\.21\.54/'
de=root@92.243.74.67
ru=root@193.233.250.22
remote() {
    ssh -oBatchMode=yes -oStrictHostKeyChecking=yes -oConnectTimeout=8 "$@"
}
python3 - <<'PY'
import base64
import http.client
from pathlib import Path
import re
import socket

count = 0
for line in Path('/usr/local/etc/xray/lastvn.tokens').read_text().splitlines():
    if not line.strip():
        continue
    token = line.split()[1]
    if not re.fullmatch('[a-f0-9]{32}', token):
        raise SystemExit('Invalid token format')
    for accept in ('text/plain', 'text/html'):
        conn = http.client.HTTPConnection('localhost', timeout=6)
        with socket.socket(socket.AF_UNIX) as sock:
            sock.settimeout(6)
            sock.connect('/run/lastvn-subscription/http.sock')
            conn.sock = sock
            conn.request('GET', '/sub/' + token, headers={'Accept':accept})
            response = conn.getresponse()
            body = response.read()
            if response.status != 200:
                raise SystemExit(f'NL HTTP {response.status}')
            if accept == 'text/plain':
                body = base64.b64decode(response.getheader('announce', '').removeprefix('base64:'))
            if '16 декабря 2026'.encode() not in body:
                raise SystemExit('NL_NOTICE_MISSING')
    count += 1
if not count:
    raise SystemExit('No accounts')
print('NL_NOTICE_VERIFIED', count)
PY
report='systemctl list-units --state=active --no-legend --plain | awk '\''/^(lastvn|lastos|xray|nginx|wg-quick|mtg|mtproxy).*\.(service|timer)$/ {print $1}'\'' | xargs echo
ss -H -lnt | awk '\''{print $4}'\'' | grep -E ":(80|443|194[0-9]+|8443)$" | xargs echo'
echo NL
bash -c "$report"
echo DE
remote "$de" "$report"
remote "$de" 'test "$(cat /etc/lastvn-direct-ws/role)" = de && systemctl is-active --quiet lastvn-direct-ws'
remote "$ru" 'test "$(cat /etc/lastvn-direct-ws/role)" = ru && systemctl is-active --quiet lastvn-direct-ws'
hostkey=$(remote "$ru" 'cut -d" " -f1,2 /etc/ssh/ssh_host_ed25519_key.pub')
[[ $hostkey =~ ^ssh-ed25519[[:space:]][A-Za-z0-9+/]{68}$ ]]
pub=$(remote "$de" "bash -s -- '$hostkey'" <<'DE'
set -eu
umask 077
mkdir -p /root/.ssh
cd /root/.ssh
if ! test -f lastvn_ru; then
    ssh-keygen -q -t ed25519 -N '' -f lastvn_ru </dev/null
fi
printf '193.233.250.22 %s\n' "$1" > lastvn_ru.hosts
ssh-keygen -y -f lastvn_ru </dev/null | cut -d' ' -f1,2
DE
)
[[ $pub =~ ^ssh-ed25519[[:space:]][A-Za-z0-9+/]{68}$ ]]
remote "$ru" 'set -e
tmp=$(mktemp /usr/local/sbin/.lastvn-receiver.XXXXXXXX)
cat > "$tmp"
python3 -m py_compile "$tmp"
chmod 700 "$tmp"
mv "$tmp" /usr/local/sbin/lastvn-de-receiver' < central-ws.py
remote "$ru" "bash -s -- '$pub'" <<'RU'
set -eu
umask 077
mkdir -p /root/.ssh
cd /root/.ssh
cat > /usr/local/sbin/lastvn-de-gate <<'GATE'
#!/bin/sh
case "$SSH_ORIGINAL_COMMAND" in
    check) systemctl is-active --quiet lastvn-direct-ws && echo DE_RU_SSH_OK ;;
    sync) exec /usr/bin/python3 /usr/local/sbin/lastvn-de-receiver receive ru ;;
    *) exit 1 ;;
esac
GATE
chmod 700 /usr/local/sbin/lastvn-de-gate
entry="from=\"92.243.74.67\",restrict,command=\"/usr/local/sbin/lastvn-de-gate\" $1 lastvn-de-sync"
exec 9>>authorized_keys
flock 9
grep -qxF "$entry" authorized_keys || printf '\n%s\n' "$entry" >&9
RU
remote "$de" 'ssh -oBatchMode=yes -oIdentitiesOnly=yes -i /root/.ssh/lastvn_ru -oStrictHostKeyChecking=yes -oUserKnownHostsFile=/root/.ssh/lastvn_ru.hosts -oConnectTimeout=8 root@193.233.250.22 check'
