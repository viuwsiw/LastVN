# Sourced only inside the disposable network namespaces in linux.sh.
py=$2
cp nginx.conf "$dir/"
ip netns exec "$ru" /usr/bin/python3 -B link.py echo &
ip netns exec "$ru" nginx -p "$dir/" -c nginx.conf -g 'daemon off;' &
modes=(stock trial trial stock)
if [[ ${3:-abba} == baab ]]; then modes=(trial stock stock trial); fi
for mode in "${modes[@]}"; do
  ip netns exec "$ru" "$py" -B stability.py server "$mode" "$dir" &
  server=$!
  sleep 0.6
  ip netns exec "$de" "$py" -B stability.py client "$mode" "$dir" &
  client=$!
  sleep 0.7
  D ping -6 -c 1 -w 10 fd13::2 >/dev/null
  echo "MODE $mode"
  R awk '/^Udp6RcvbufErrors/ {print "BEFORE_RU",$2}' /proc/net/snmp6
  R awk '/^Udp:/{print "UDP_BEFORE",$0}' /proc/net/snmp
  for i in 1 2 3; do
    D "$py" -B stability.py bench "$mode" "$dir" "$server"
  done
  R awk '/^Udp:/{print "UDP_AFTER",$0}' /proc/net/snmp
  for i in 1 2; do
    D "$py" -B stability.py recover "$mode" "$dir"
  done
  kill "$client" "$server"
  wait "$client" || true
  wait "$server" || true
done
echo STABILITY_LAB_OK
