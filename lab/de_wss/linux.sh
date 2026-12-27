#!/bin/bash
# Only on ephemeral runners. No access to production endpoints or client data.
set -euo pipefail
cd "$(dirname "$0")"
umask 077
work=$(mktemp -d)
de="labde$$"
client="labcl$$"
link="labbn$$"
cleanup() {
  set +e
  for ns in "$client" "$de" "$link"; do
    ip netns pids "$ns" 2>/dev/null | xargs -r kill
    ip netns del "$ns" 2>/dev/null
  done
  rm -f "$work"/{nginx.conf,nginx.pid,cert,key,server.json,client.json}
  rmdir "$work"
}
trap cleanup EXIT
D() { ip netns exec "$de" "$@"; }
C() { ip netns exec "$client" "$@"; }
ip netns add "$client"
ip netns add "$de"
if [[ ${4:-} == bbr ]]; then
  modprobe tcp_bbr || true
  D sysctl -qw net.ipv4.tcp_congestion_control=bbr
fi
if [[ ${2:-} == downstream ]]; then
  ip netns add "$link"
  ip link add edge netns "$client" type veth peer name out netns "$link"
  ip link add edge netns "$de" type veth peer name upstream netns "$link"
  B() { ip netns exec "$link" "$@"; }
  B ip link add br0 type bridge
  B ip link set br0 up
  for dev in upstream out; do
    B ip link set "$dev" master br0
    B ip link set "$dev" up
    B ethtool -K "$dev" tso off gso off gro off
  done
  B tc qdisc add dev out root handle 1: htb default 1
  B tc class add dev out parent 1: classid 1:1 htb rate 80mbit ceil 80mbit burst 16k cburst 16k quantum 1500
  B tc qdisc replace dev out parent 1:1 handle 10: pfifo limit 256
else
  ip link add edge netns "$client" type veth peer name edge netns "$de"
fi
for ns in "$de" "$client"; do
  ip -n "$ns" link set lo up
  ip -n "$ns" link set edge up
  ip netns exec "$ns" tc qdisc replace dev edge root netem delay 25ms limit 4000
done
ip -n "$client" addr add 10.77.0.1/24 dev edge
ip -n "$de" addr add 10.77.0.2/24 dev edge
ip -n "$de" addr add 192.0.2.1/32 dev lo
ip -n "$de" -6 addr add 2001:db8::1/128 dev lo nodad
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=ws.test -addext 'subjectAltName=DNS:ws.test' -out "$work/cert" -keyout "$work/key" 2>/dev/null
python3 -IB bench.py config "$work" 75
D nginx -p "$work/" -c nginx.conf -g 'daemon off;' &
kind=${2:-startup}
D python3 -IB -u bench.py meter "${kind/downstream/load}" &
C env SSL_CERT_FILE="$work/cert" "$1" run -c "$work/client.json" &
if [[ $kind == load || $kind == downstream ]]; then
  ip netns exec "$de" "$1" run -c "$work/server.json" &
  server=$!
  sleep 1
  kill -0 "$server"
  C tc qdisc replace dev edge root netem delay 50ms limit 4000
  for ns in "$client" "$de"; do
    ip netns exec "$ns" ethtool -K edge tso off gso off gro off
  done
  if [[ $kind == downstream ]]; then
    for mode in $3; do
      case "$mode" in
        plain) D tc qdisc del dev edge root 2>/dev/null || true
               D tc qdisc show dev edge | grep 'qdisc noqueue' ;;
        fq_codel) D tc qdisc replace dev edge root handle 2: fq_codel ;;
        fq) D tc qdisc replace dev edge root handle 5: fq ;;
        pace) D tc qdisc replace dev edge root handle 3: htb default 1
              D tc class add dev edge parent 3: classid 3:1 htb rate 76mbit ceil 76mbit burst 16k cburst 16k quantum 1500
              D tc qdisc replace dev edge parent 3:1 handle 4: fq_codel ;;
        *) exit 2 ;;
      esac
      C python3 -IB load.py "$mode"
      B tc -s qdisc show dev out
      D tc -s qdisc show dev edge
      sleep 1
    done
    echo DE_DOWNSTREAM_OK
    exit
  fi
  D tc qdisc replace dev edge root handle 1: htb default 1
  D tc class add dev edge parent 1: classid 1:1 htb rate 80mbit ceil 80mbit burst 16k cburst 16k quantum 1500
  D sysctl -n net.ipv4.tcp_congestion_control
  handle=10
  for mode in $3; do
    args=("$mode")
    if [[ $mode == pfifo ]]; then args+=(limit 256); fi
    D tc qdisc replace dev edge parent 1:1 handle "$((++handle)):" "${args[@]}"
    D tc qdisc show dev edge | grep "qdisc $mode "
    C python3 -IB load.py "$mode"
    D tc -s qdisc show dev edge
    sleep 1
  done
  echo DE_LOAD_OK
  exit
fi
for delay in 200 75 100; do
  D python3 -IB bench.py config "$work" "$delay"
  ip netns exec "$de" "$1" run -c "$work/server.json" &
  server=$!
  sleep 1
  kill -0 "$server"
  [[ $(D ss -Hlnpt 'sport = :19449' | wc -l) == 1 ]]
  D ss -Hlnpt 'sport = :19449' | grep -q "pid=$server,"
  C python3 -IB bench.py run "$delay" normal
  D ip6tables -A OUTPUT -d 2001:db8::1 -p tcp --dport 9090 --syn -j DROP
  C python3 -IB bench.py run "$delay" stalled
  D ip6tables -nvL OUTPUT
  D ip6tables -F OUTPUT
  kill "$server"
  wait "$server" || true
  [[ -z $(D ss -Hlnpt 'sport = :19449') ]]
done
D tc -s qdisc show dev edge
echo DE_WSS_OK
