# Only in the disposable release pair after its authenticated WG link is up.
script=../lab/release/over50.py
D ip link set lv-ru6 mtu 16384
R ip link set lv-ru6 mtu 16384
R /usr/bin/python3 -IB "$script" install "$dir"
R nginx -p "$dir/" -c nginx.conf -t -q
R nginx -p "$dir/" -c nginx.conf -s reload
ip netns exec "$de" /usr/bin/python3 -IB -u "$script" de "$dir" &
gateway=$!
R /usr/bin/python3 -IB -u "$script" ru "$dir"
wait "$gateway"
rm -f "$dir"/{de-ready,ru-ready,de-done}
D ping -6 -c 1 -w 10 -s 16336 -M do fd42:4c56:72::1
echo OVER50_WG_WSS_PAIR_OK
