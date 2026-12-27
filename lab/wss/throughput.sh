# Sourced in the disposable bridge fixture before it starts either relay.
lab=../lab/wss
export LC_ALL=C
case $2 in
  abc) series="a b c c b a" ;;
  cba) series="c b a a b c" ;;
  *) exit 2 ;;
esac
R tc qdisc replace dev edge root netem delay 20ms limit 10000
for ns in "$de" "$ru"; do
  ip -n "$ns" link set lv-ru6 mtu 16384
  ip netns exec "$ns" sysctl net.ipv4.tcp_congestion_control net.ipv4.tcp_rmem net.ipv4.tcp_wmem
done
R iperf3 -s -6 -D
ip netns exec "$ru" /usr/bin/python3 -IB "$lab/burst.py" ru &
sleep .25
D /usr/bin/python3 -IB "$lab/bulk.py" raw fd12::2
cp ../lab/ru6/nginx.conf "$dir/nginx.conf"
R nginx -p "$dir/" -c nginx.conf
worker=$(pgrep -P "$(cat "$dir/nginx.pid")")
for mode in $series; do
  echo "MODE $mode"
  D ip tcp_metrics flush all
  R ip tcp_metrics flush all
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
  kill "$client" "$server"
  wait "$client" || true
  wait "$server" || true
done
echo WSS_MATRIX_OK
