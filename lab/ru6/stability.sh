# Sourced only inside the disposable network namespaces in linux.sh.
py=$2
ip netns exec "$ru" /usr/bin/python3 -B link.py echo &
modes=(default wide wide default)
if [[ ${3:-abba} == baab ]]; then modes=(wide default default wide); fi
if [[ ${4:-buffers} == recovery ]]; then
  modes=(stock trial trial stock)
  if [[ ${3:-abba} == baab ]]; then modes=(trial stock stock trial); fi
fi
for mode in "${modes[@]}"; do
  cp nginx.conf "$dir/"
  if [[ $mode == wide ]]; then
    sed -i '/proxy_buffering off;/a\            proxy_buffer_size 64k;\n            proxy_buffers 4 64k;' "$dir/nginx.conf"
  fi
  ip netns exec "$ru" nginx -p "$dir/" -c nginx.conf -g 'daemon off;' &
  nginx=$!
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
  worker=$(pgrep -P "$nginx" -x nginx)
  for i in 1 2 3 4 5; do
    D "$py" -B stability.py bench "$mode" "$dir" "$server" "$worker"
  done
  R awk '/^Udp:/{print "UDP_AFTER",$0}' /proc/net/snmp
  R tc -s qdisc show dev edge
  D "$py" -B stability.py recover "$mode" "$dir"
  kill "$client" "$server" "$nginx"
  wait "$client" || true
  wait "$server" || true
  wait "$nginx" || true
done
echo STABILITY_LAB_OK
