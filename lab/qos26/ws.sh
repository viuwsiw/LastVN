#!/bin/bash
# Disposable runner only. Delay and Gbit serialization run on a separate router
# to keep Linux TCP Small Queues on the actual endpoints out of netem.
set -euo pipefail
test -n "$RUNNER_TEMP" && test -x "$RUNNER_TEMP/xray"
test "$(id -u)" = 0
export LC_ALL=C
umask 077
dir=$(mktemp -d)
de="lvwsd$$"
cli="lvwsc$$"
router="lvwsr$$"
created=()
cleanup() {
  set +e
  for ns in "$@"; do
    ip netns pids "$ns" | xargs -r kill
    ip netns del "$ns"
  done
  rm -f "$dir"/{cert,key,nginx.conf,nginx.pid,xray,owner,meter}
  if [[ -d "$dir/nginx" ]]; then
    rmdir "$dir"/nginx/{body,proxy,fastcgi,uwsgi,scgi} "$dir/nginx"
  fi
  rmdir "$dir"
}
trap 'cleanup "${created[@]}"' EXIT
for ns in "$de" "$cli" "$router"; do
  ip netns add "$ns"
  created+=("$ns")
  ip -n "$ns" link set lo up
done
join() {
  ip link add edge netns "$1" type veth peer name "$2" netns "$router"
  ip -n "$1" addr add "192.0.2.$3/30" dev edge
  ip -n "$router" addr add "192.0.2.$4/30" dev "$2"
  ip -n "$1" link set edge up
  ip -n "$router" link set "$2" up
  ip -n "$1" route add "192.0.2.$5/32" via "192.0.2.$4"
}
join "$de" de 1 2 5
join "$cli" client 5 6 1
ip netns exec "$router" sysctl -qw net.ipv4.ip_forward=1
# stable_core.fetch() has pinned and validated this release on the runner.
install -m 0555 "$RUNNER_TEMP/xray" "$dir/xray"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=ws.invalid \
  -addext 'subjectAltName=DNS:ws.invalid' -out "$dir/cert" -keyout "$dir/key" 2>/dev/null
chmod 0444 "$dir/cert"
chmod 0711 "$dir"
/usr/bin/python3 -IBu lab/qos26/ws.py probe "$dir" "$de" "$cli" "$router"
