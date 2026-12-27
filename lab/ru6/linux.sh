#!/bin/bash
# Reserved for disposable CI machines. No changes to host network settings.
set -euo pipefail
cd "$(dirname "$0")"
umask 077
dir=$(mktemp -d)
keys=$(mktemp -d /etc/wireguard/lv-lab.XXXXXXXX)
de="lvde$$"
ru="lvru$$"
cleanup() {
  set +e
  for ns in "$de" "$ru"; do
    ip netns pids "$ns" 2>/dev/null | xargs -r kill
    ip netns del "$ns" 2>/dev/null
  done
  rm -f "$dir"/{cert,key,nginx.pid,nginx.conf} "$keys"/{de.key,ru.key,de.pub,ru.pub}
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
  ip -n "$ns" link add wg0 type wireguard
done
echo WG_KEYS
for role in de ru; do
  wg genkey > "$keys/$role.key"
  wg pubkey < "$keys/$role.key" > "$keys/$role.pub"
done
D ip -6 addr add fd12::1/64 dev edge nodad
R ip -6 addr add fd12::2/64 dev edge nodad
D ip -6 addr add fd13::1/64 dev wg0 nodad
R ip -6 addr add fd13::2/64 dev wg0 nodad
echo WG_CONFIG
R wg set wg0 private-key "$keys/ru.key" listen-port 51877 peer "$(cat "$keys/de.pub")" allowed-ips fd13::1/128
D wg set wg0 private-key "$keys/de.key" listen-port 51877 peer "$(cat "$keys/ru.pub")" allowed-ips fd13::2/128 endpoint 127.0.0.1:51878
echo WG_CONFIG_OK
D ip link set wg0 mtu 1280 up
R ip link set wg0 mtu 1280 up
R tc qdisc replace dev edge root netem delay 20ms
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=lab -addext 'subjectAltName=IP:fd12::2' -out "$dir/cert" -keyout "$dir/key" 2>/dev/null
if [[ ${1:-} == stability ]]; then
  source stability.sh
  exit
fi
connect() {
  ip netns exec "$de" /usr/bin/python3 -B link.py de "$dir" &
  client=$!
  sleep 1
  D ping -6 -c 1 -w 10 fd13::2 >/dev/null
}
run_case() {
  connect
  # Outer WSS keeps its congestion control. Keep new inner flows on CUBIC.
  D sysctl -qw net.ipv4.tcp_congestion_control=cubic
  D ss -Htin state established '( dport = :19450 )' | awk 'NR==2 {print "OUTER", $1}'
  D ping -6 -M do -s "$(($2-48))" -c 3 -i .2 -W 2 fd13::2 | tail -2
  if D ping -6 -M do -s "$(($2-47))" -c 1 -W 1 fd13::2 >/dev/null 2>&1; then exit 1; fi
  echo "BOUNDARY_OK $2"
  for repeat in 1 2 3; do
    D /usr/bin/python3 -B link.py load "$1" "$2" "$server"
  done
  kill "$client"
  wait "$client" || true
}
D sysctl -qw net.ipv4.tcp_congestion_control=cubic
if [[ ${1:-} == relay ]]; then
  export PROXY_LAB=1
  ip netns exec "$ru" /usr/bin/python3 -B link.py echo &
  cp nginx.conf "$dir/"
  ip netns exec "$ru" nginx -p "$dir/" -c nginx.conf -g 'daemon off;' &
  modes=(system isolated isolated system)
  if [[ ${3:-abba} == baab ]]; then modes=(isolated system system isolated); fi
  for mode in "${modes[@]}"; do
    py=${4:-/usr/bin/python3}
    if [[ $mode == isolated ]]; then py=$2; fi
    "$py" -B -c 'import aiohttp,platform; print("RU_AIOHTTP",aiohttp.__version__,platform.python_version())'
    ip netns exec "$ru" "$py" -B ../../core-routing/ru6-ws.py ru &
    server=$!
    sleep 1
    run_case "$mode" 1280
    kill "$server"
    wait "$server" || true
  done
  echo RELAY_AB_OK
  exit
fi
ip netns exec "$ru" /usr/bin/python3 -B link.py ru "$dir" &
server=$!
sleep 1
run_case cubic 1280
D tc qdisc replace dev edge root fq
run_case cubic_fq 1280
modprobe tcp_bbr || true
if D sysctl -qw net.ipv4.tcp_congestion_control=bbr; then
  run_case bbr_fq 1280
else
  echo NO_BBR
fi
# Compare the next two changes against cubic_fq.
D ip link set wg0 mtu 1400
R ip link set wg0 mtu 1400
run_case mtu_trial 1400
D ip link set wg0 mtu 1280
R ip link set wg0 mtu 1280
D sysctl -qw net.ipv4.tcp_rmem="4096 131072 16777216" net.ipv4.tcp_wmem="4096 16384 16777216"
run_case buffers 1280
start=$(date +%s%3N)
sleep 2
connect
echo "RECOVERY_WITH_2S_RESTART_MS $(( $(date +%s%3N) - start ))"
echo WG_WSS_OK
