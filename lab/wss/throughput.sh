# Sourced in the disposable bridge fixture before it starts either relay.
lab=../lab/wss
export LC_ALL=C
delay=20
case $2 in
  abc) series="a b c c b a" ;;
  cba) series="c b a a b c" ;;
  low20|low50) series="a d p q q p d a"; delay=${2#low} ;;
  reverse20|reverse50) series="q p d a a d p q"; delay=${2#reverse} ;;
  window) series="d w n n w d"; delay=50 ;;
  mirror) series="n w d d w n"; delay=50 ;;
  *) exit 2 ;;
esac
echo "RTT_MS $delay"
R tc qdisc replace dev edge root netem delay "${delay}ms" limit 10000
for ns in "$de" "$ru"; do
  ip -n "$ns" link set lv-ru6 mtu 16384
  ip netns exec "$ns" sysctl net.ipv4.tcp_congestion_control net.ipv4.tcp_rmem net.ipv4.tcp_wmem
done
R iperf3 -s -6 -D
ip netns exec "$ru" /usr/bin/python3 -IB "$lab/burst.py" ru &
sleep .25
D /usr/bin/python3 -IB "$lab/bulk.py" raw fd12::2
for mode in $series; do
  echo "MODE $mode"
  D ip tcp_metrics flush all
  R ip tcp_metrics flush all
  for ns in "$de" "$ru"; do
    if [[ $2 == window || $2 == mirror ]]; then
      limit=4194304
      if [[ $mode == w || $mode == n ]]; then limit=16777216; fi
      ip netns exec "$ns" sysctl -w net.ipv4.tcp_wmem="4096 16384 $limit"
    fi
    if ip netns exec "$ns" tc qdisc show dev lv-ru6 | grep -q '^qdisc fq '; then
      ip netns exec "$ns" tc qdisc del dev lv-ru6 root
    fi
    if [[ $mode == p || $mode == q ]]; then
      ip netns exec "$ns" tc qdisc add dev lv-ru6 root fq
    fi
    ip netns exec "$ns" tc qdisc show dev lv-ru6
  done
  cp ../lab/ru6/nginx.conf "$dir/nginx.conf"
  if [[ $mode == n ]]; then
    sed -i '/proxy_buffering off;/a\            proxy_buffer_size 64k;\n            proxy_buffers 4 64k;' "$dir/nginx.conf"
  fi
  ip netns exec "$ru" nginx -p "$dir/" -c nginx.conf -g 'daemon off;' &
  master=$!
  sleep .2
  worker=$(pgrep -P "$master")
  if [[ $mode == c ]]; then
    relay=("$RUNNER_TEMP/relay")
    extra=()
  else
    relay=(/usr/bin/python3 -IB "$lab/relay.py")
    extra=("$mode")
  fi
  ip netns exec "$ru" "${relay[@]}" ru "${extra[@]}" &
  server=$!
  sleep .4
  ip netns exec "$de" env SSL_CERT_FILE="$dir/cert" "${relay[@]}" de "${extra[@]}" &
  client=$!
  sleep .6
  D ping -6 -c 1 -w 8 -M do -s 16336 fd42:4c56:72::1
  D /usr/bin/python3 -IB "$lab/burst.py" "$mode"
  D /usr/bin/python3 -IB "$lab/bulk.py" "$mode" fd42:4c56:72::1 "$client" "$server" "$worker"
  D ss -Htin state established '( dport = :19450 )'
  R ss -Htin state established '( sport = :19450 )'
  R tc -s qdisc show dev edge
  D tc -s qdisc show dev lv-ru6
  R tc -s qdisc show dev lv-ru6
  kill "$client" "$server" "$master"
  wait "$client" || true
  wait "$server" || true
  wait "$master"
done
echo WSS_MATRIX_OK
