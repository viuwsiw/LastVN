# Sourced only inside the disposable GitHub runner's WG-over-WSS fixture.
test_script=../lab/release/mtu.py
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
