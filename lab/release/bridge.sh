#!/bin/bash
# Disposable GitHub runner only. Both interfaces are inside network namespaces.
set -euo pipefail
test -n "$RUNNER_TEMP" || exit 1
cd core-routing
umask 077
dir=$(mktemp -d)
keys=$(mktemp -d /etc/wireguard/lv-lab.XXXXXXXX)
mock=/run/systemd/system/wg-quick@lv-ru6.service
drop=/run/systemd/system/lastvn-link-pace.service.d
test ! -e "$mock" && test ! -e "$drop" || exit 2
de=lvde$$
ru=lvru$$
cleanup() {
  set +e
  if [[ ${1:-} != mtu && -e $mock ]]; then
    systemctl stop lastvn-link-echo.service wg-quick@lv-ru6.service
    rm -f "$mock" "$drop/lab.conf"
    rmdir "$drop"
    systemctl daemon-reload
  fi
  for ns in "$de" "$ru"; do
    ip netns pids "$ns" | xargs -r kill
    ip netns del "$ns"
  done
  rm -f "$dir"/{cert,key,nginx.pid,nginx.conf,relay.py} "$keys"/{de.key,ru.key,de.pub,ru.pub}
  rm -f "$dir"/{de,ru}.{conf,bak} "$dir/nl.bak"
  rmdir "$dir" "$keys"
}
trap cleanup EXIT
D() { ip netns exec "$de" "$@"; }
R() { ip netns exec "$ru" "$@"; }
ip netns add "$de"
ip netns add "$ru"
ip link add edge netns "$de" type veth peer name edge netns "$ru"
for ns in "$de" "$ru"; do
  ip -n "$ns" link set lo up
  ip -n "$ns" link set edge up
  ip -n "$ns" link add lv-ru6 type wireguard
done
for role in de ru; do
  wg genkey > "$keys/$role.key"
  wg pubkey < "$keys/$role.key" > "$keys/$role.pub"
done
D ip -6 addr add fd12::1/64 dev edge nodad
R ip -6 addr add fd12::2/64 dev edge nodad
D ip -6 addr add fd42:4c56:72::3/128 dev lv-ru6 nodad
R ip -6 addr add fd42:4c56:72::1/128 dev lv-ru6 nodad
R wg set lv-ru6 private-key "$keys/ru.key" listen-port 51877 peer "$(cat "$keys/de.pub")" allowed-ips fd42:4c56:72::3/128
D wg set lv-ru6 private-key "$keys/de.key" listen-port 51877 peer "$(cat "$keys/ru.pub")" allowed-ips fd42:4c56:72::1/128 endpoint 127.0.0.1:51878
D ip link set lv-ru6 mtu 1280 up
R ip link set lv-ru6 mtu 1280 up
D ip -6 route add fd42:4c56:72::1/128 dev lv-ru6
R ip -6 route add fd42:4c56:72::3/128 dev lv-ru6
R tc qdisc replace dev edge root netem delay 20ms
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=lab.invalid -addext 'subjectAltName=DNS:lab.invalid' -out "$dir/cert" -keyout "$dir/key" 2>/dev/null
if [[ ${1:-} == wss ]]; then
  source ../lab/release/wss.sh
  exit
fi
cp ../lab/ru6/nginx.conf "$dir/nginx.conf"
R nginx -p "$dir/" -c nginx.conf
ip netns exec "$ru" /usr/bin/python3 -IB ru6-ws.py ru &
ru_pid=$!
/usr/bin/python3 -B - "$dir" <<'PY'
from pathlib import Path
import sys, link_release as r
body = r.bridge(Path('ru6-ws.py').read_bytes()).decode()
body = body.replace('2a14:a084:20ad::2', 'fd12::2').replace('193-233-250-22.sslip.io', 'lab.invalid')
Path(sys.argv[1], 'relay.py').write_text(body)
PY
ip netns exec "$de" env SSL_CERT_FILE="$dir/cert" /usr/bin/python3 -IB "$dir/relay.py" de &
de_pid=$!
sleep 1
D ping -6 -c 1 -w 10 fd42:4c56:72::1
if [[ ${1:-} == over50 ]]; then
  source ../lab/release/over50.sh
  exit
fi
if [[ ${1:-} == mtu ]]; then
  source ../lab/release/mtu.sh
  exit
fi
R /usr/bin/python3 -B - "$ru" <<'PY'
import link_pace as p, sys
run = p.run
def isolated(cmd, *args):
    if cmd == 'systemd-run':
        return run(cmd, '-p', 'NetworkNamespacePath=/run/netns/'+sys.argv[1], *args)
    return run(cmd, *args)
p.run = isolated
p.start_ru()
PY
mkdir "$drop"
printf '[Service]\nNetworkNamespacePath=/run/netns/%s\n' "$de" > "$drop/lab.conf"
printf '[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/bin/true\n' > "$mock"
systemctl daemon-reload
systemctl start wg-quick@lv-ru6.service
D /usr/bin/python3 -B - <<'PY'
import link_pace as p, time, subprocess
from unittest.mock import patch
p.verify(True)
p.tc('qdisc', 'add', 'root', 'fq')
try:
    p.trial()
except RuntimeError as err:
    assert str(err) == 'CUSTOM_QUEUE_PRESERVED'
else:
    raise AssertionError('overwrote prior qdisc')
assert p.queues()[0]['kind'] == 'fq'
p.tc('qdisc', 'del', 'root')
tc = p.tc
def reject_leaf(kind, op, *args):
    if 'fq_codel' in args:
        raise RuntimeError('simulated unavailable leaf')
    return tc(kind, op, *args)
with patch.object(p, 'tc', reject_leaf):
    try:
        p.shape(100)
    except RuntimeError as err:
        print('PARTIAL', err, p.queues())
        assert str(err) == 'simulated unavailable leaf' and p.unused(p.queues())
    else:
        raise AssertionError('injection failed')
p.trial()
if not p.installed():
    p.persist(p.target([p.sample('LIFECYCLE_ONLY')]))
p.trial()
p_id = lambda: p.run('systemctl', 'show', '-p', 'InvocationID', '--value', p.UNIT.name)
prior = p_id()
p.run('systemctl', 'restart', 'wg-quick@lv-ru6.service')
for _ in range(100):
    if (p_id() != prior and p.own(p.queues()) and
            p.run('systemctl', 'show', '-p', 'ActiveState', '--value', p.UNIT.name) == 'active'):
        break
    time.sleep(.1)
else:
    subprocess.run(['journalctl', '-u', p.UNIT.name, '--no-pager'])
    raise AssertionError(p.queues())
p.remove()
assert p.unused(p.queues())
assert not p.EXE.exists() and not p.UNIT.exists()
print('PACE_RESTART_ROLLBACK_OK')
PY
R /usr/bin/python3 -IB link_pace.py stop
