# Sourced only inside the disposable GitHub runner's WG-over-WSS fixture.
test_script=../lab/release/mtu.py
R wg set lv-ru6 peer "$(wg genkey | wg pubkey)" allowed-ips fd42:4c56:72::2/128
R ip -6 route add fd42:4c56:72::2/128 dev lv-ru6
R /usr/bin/python3 -IB "$test_script" ru "$dir" "$ru_pid" retire
D ping -6 -c 1 -w 5 fd42:4c56:72::1
ip netns exec "$ru" /usr/bin/python3 -IB "$test_script" ru "$dir" "$ru_pid" socks &
sleep .25
for action in reject save; do
  ip netns exec "$ru" /usr/bin/python3 -IB -u "$test_script" ru "$dir" "$ru_pid" "$action" &
  listener=$!
  sleep .5
  D /usr/bin/python3 -IB -u "$test_script" de "$dir" "$de_pid" "$action"
  wait "$listener"
done
D ping -6 -M do -s 16336 -c 2 -w 5 fd42:4c56:72::1
R /usr/bin/python3 -IB "$test_script" ru "$dir" "$ru_pid" rollback
D /usr/bin/python3 -IB "$test_script" de "$dir" "$de_pid" rollback
D ping -6 -M do -s 1232 -c 2 -w 5 fd42:4c56:72::1
echo MTU_PAIR_ROLLBACK_OK
