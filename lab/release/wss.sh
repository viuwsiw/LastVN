# Called by bridge.sh inside a fresh, disposable pair of WG lab namespaces.
scenario=${2:?use reject, interrupt or save in separate bridge.sh calls}
test_script=../lab/release/wss.py
D ip link set lv-ru6 mtu 16384
R ip link set lv-ru6 mtu 16384
cp ../lab/ru6/nginx.conf "$dir/nginx.conf"
R nginx -p "$dir/" -c nginx.conf
ip netns exec "$ru" /usr/bin/python3 -IB ../lab/release/mtu.py ru "$dir" 0 socks &
ip netns exec "$ru" /usr/bin/python3 -IB -u "$test_script" ru "$dir" "$scenario" "$ru" &
listener=$!
sleep .5
D /usr/bin/python3 -IB -u "$test_script" de "$dir" "$scenario" "$de"
wait "$listener"
rm -f "$dir/listening" "$dir"/{de,ru}-{saved,restored,healthy}
echo "WSS_PAIR_VERIFIED $scenario"
