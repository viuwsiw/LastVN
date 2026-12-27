#!/bin/bash
# Reserved for disposable CI machines. No changes to host network settings.
set -euo pipefail
cd "$(dirname "$0")/../ru6"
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
modprobe tcp_bbr || true
relay=stability.py
extra=()
if [[ ${4:-} == verify || ${4:-} == loss ]]; then
  relay=../capacity/fixed.py
  if [[ $4 == loss ]]; then extra=(loss random 0.05%); fi
fi
for ns in "$de" "$ru"; do
  ip netns exec "$ns" tc qdisc add dev edge root netem delay "${1}ms" limit 20000 "${extra[@]}"
  ip netns exec "$ns" sysctl -w net.ipv4.tcp_congestion_control=bbr
  if [[ ${3:-} == profile ]]; then
    # Apply only the TCP parameters of lastvn.sh scoped to this namespace.
    ip netns exec "$ns" sysctl -w net.ipv4.tcp_rmem="4096 1048576 67108864" \
      net.ipv4.tcp_wmem="4096 1048576 67108864" net.ipv4.tcp_window_scaling=1 \
      net.ipv4.tcp_mtu_probing=1 net.ipv4.tcp_slow_start_after_idle=0 \
      net.ipv4.tcp_notsent_lowat=131072
  fi
  ip netns exec "$ns" /usr/bin/python3 -IB ../capacity/speed.py server &
done
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=lab -addext 'subjectAltName=IP:fd12::2' -out "$dir/cert" -keyout "$dir/key" 2>/dev/null
cp nginx.conf "$dir/"
ip netns exec "$ru" nginx -p "$dir/" -c nginx.conf -g 'daemon off;' &
nginx=$!
sleep 0.6
worker=$(pgrep -P "$nginx" -x nginx)
modes=(plain wg w1280 w4096 w8192 w16384 w1280)
if [[ $2 == reverse ]]; then modes=(w1280 w16384 w8192 w4096 w1280 wg plain); fi
if [[ ${3:-} == stress || ${3:-} == profile ]]; then
  # One echo responder on the synthetic origin. Keep the same channels
  # alive for the shared burst and the outer-WSS reset test.
  ip netns exec "$ru" /usr/bin/python3 -B link.py echo &
  modes=(w1280 w8192 w16384 w32768 b16384)
  if [[ $2 == reverse ]]; then modes=(b16384 w32768 w16384 w8192 w1280); fi
  if [[ $3 == profile ]]; then
    modes=(w1280 b1280 w8192 b8192 b16384 b32768)
    if [[ $2 == reverse ]]; then modes=(b32768 b16384 b8192 w8192 b1280 w1280); fi
  fi
fi
if [[ $relay == ../capacity/fixed.py ]]; then
  modes=(w1280 w16384 b16384 b16384 w16384 w1280)
  if [[ $2 == reverse ]]; then modes=(b16384 w16384 w1280 w1280 w16384 b16384); fi
fi
for mode in "${modes[@]}"; do
  pids=()
  dst=fd13::2
  src=fd13::1
  if [[ $mode == plain ]]; then
    dst=fd12::2
    src=fd12::1
  else
    mtu=1280
    endpoint='[fd12::2]:51877'
    if [[ $mode != wg ]]; then
      mtu=${mode:1}
      tuning=base
      if [[ $mode == b* ]]; then tuning=both; fi
      endpoint=127.0.0.1:51878
      ip netns exec "$ru" /usr/bin/python3 -B -u "$relay" server "$tuning" "$dir" &
      server=$!
      sleep .3
      ip netns exec "$de" /usr/bin/python3 -B -u "$relay" client "$tuning" "$dir" &
      client=$!
      pids=("$client" "$server" "$worker")
      sleep .6
    fi
    D ip link set wg0 mtu "$mtu"
    R ip link set wg0 mtu "$mtu"
    D wg set wg0 peer "$(cat "$keys/ru.pub")" remove
    R wg set wg0 peer "$(cat "$keys/de.pub")" remove
    R wg set wg0 peer "$(cat "$keys/de.pub")" allowed-ips fd13::1/128
    D wg set wg0 peer "$(cat "$keys/ru.pub")" allowed-ips fd13::2/128 endpoint "$endpoint"
    D ping -6 -M do -s "$((mtu-48))" -c 1 -w 10 "$dst" >/dev/null
    if D ping -6 -M do -s "$((mtu-47))" -c 1 -W 1 "$dst" >/dev/null 2>&1; then exit 1; fi
    if [[ $mode != wg ]]; then
      D wg show wg0 endpoints | grep -q '127.0.0.1:51878$'
      R wg show wg0 endpoints | grep -q '127.0.0.1:'
    fi
  fi
  D ping -6 -c 2 -i .1 -w 5 "$dst" | tail -2
  for repeat in 1 2 3; do
    D /usr/bin/python3 -IB ../capacity/speed.py "$dst" "$mode" short "${pids[@]}"
  done
  D /usr/bin/python3 -IB ../capacity/speed.py "$dst" "$mode" long "${pids[@]}"
  R /usr/bin/python3 -IB ../capacity/speed.py "$src" "$mode" reverse "${pids[@]}"
  if [[ ${3:-} == stress || ${3:-} == profile ]]; then
    for repeat in 1 2 3; do
      if [[ $3 == profile && $repeat != 1 ]]; then
        D /usr/bin/python3 -B stability.py bench "$mode" "$dir" "$server" "$worker"
        continue
      fi
      D /usr/bin/python3 -IB ../capacity/speed.py "$dst" "$mode" duplex_de "${pids[@]}" &
      up=$!
      R /usr/bin/python3 -IB ../capacity/speed.py "$src" "$mode" duplex_ru "${pids[@]}" &
      down=$!
      wait "$up"
      wait "$down"
      D /usr/bin/python3 -B stability.py bench "$mode" "$dir" "$server" "$worker"
    done
    D /usr/bin/python3 -B stability.py recover "$mode" "$dir"
  fi
  if (( ${#pids[@]} )); then
    D awk 'NR>1 {print "DE_SOCKET_DROPS",$2,$NF}' /proc/net/udp
    R awk 'NR>1 {print "RU_SOCKET_DROPS",$2,$NF}' /proc/net/udp
    kill "$client" "$server"
    wait "$client" || true
    wait "$server" || true
  fi
done
D tc -s qdisc show dev edge
R tc -s qdisc show dev edge
echo CAPACITY_OK
