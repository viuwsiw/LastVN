# Sourced only inside the disposable network namespaces in linux.sh.
py=$2
ip netns exec "$ru" /usr/bin/python3 -B link.py echo &
modes=(default wide wide default)
if [[ ${3:-abba} == baab ]]; then modes=(wide default default wide); fi
if [[ ${4:-buffers} == recovery ]]; then
  modes=(stock trial trial stock)
  if [[ ${3:-abba} == baab ]]; then modes=(trial stock stock trial); fi
fi
if [[ ${4:-buffers} == receiver ]]; then
  modes=(base rx rx base)
  if [[ ${3:-abba} == baab ]]; then modes=(rx base base rx); fi
fi
if [[ ${4:-buffers} == de-queue ]]; then
  modes=(base de2 de4 de8 de16 both)
  if [[ ${3:-abba} == baab ]]; then modes=(both de16 de8 de4 de2 base); fi
fi
if [[ ${4:-buffers} == burst ]]; then
  export SINGLE_TEST=1
  modes=(base iw4 iw6 iw4rx iw6rx both)
  if [[ ${3:-abba} == baab ]]; then modes=(both iw6rx iw4rx iw6 iw4 base); fi
fi
if [[ ${4:-buffers} == pacing ]]; then
  export SINGLE_TEST=1
  modes=(base fq pace100 pace150 pace200)
  if [[ ${3:-abba} == baab ]]; then modes=(pace200 pace150 pace100 fq base); fi
fi
for mode in "${modes[@]}"; do
  if [[ ${4:-buffers} == pacing ]]; then
    # This link has one lab peer. Never apply the synthetic bandwidth to a VPS.
    if [[ $mode == base ]]; then
      if ! D tc qdisc show dev wg0 | grep -q noqueue; then D tc qdisc del dev wg0 root; fi
    elif [[ $mode == fq ]]; then
      D tc qdisc replace dev wg0 root fq
    else
      rate="${mode#pace}mbit"
      D tc qdisc replace dev wg0 root handle 1: htb default 1
      D tc class replace dev wg0 parent 1: classid 1:1 htb rate "$rate" ceil "$rate" burst 16k cburst 16k quantum 1500
      D tc qdisc replace dev wg0 parent 1:1 handle 10: fq_codel
    fi
    D tc qdisc show dev wg0
  fi
  if [[ ${4:-buffers} == burst ]]; then
    win=10
    case "$mode" in
      iw4*) win=4 ;;
      iw6*) win=6 ;;
    esac
    D ip -6 route replace fd13::2/128 dev wg0 initcwnd "$win"
    D ip -6 route show exact fd13::2/128
  fi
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
  D awk '/^Udp:/{print "DE_BEFORE",$0}' /proc/net/snmp
  worker=$(pgrep -P "$nginx" -x nginx)
  for i in 1 2 3 4 5; do
    D "$py" -B stability.py bench "$mode" "$dir" "$server" "$worker"
  done
  R awk '/^Udp:/{print "UDP_AFTER",$0}' /proc/net/snmp
  D awk '/^Udp:/{print "DE_AFTER",$0}' /proc/net/snmp
  R awk 'NR>1 {print "RU_SOCKET_DROPS",$2,$NF}' /proc/net/udp
  D awk 'NR>1 {print "DE_SOCKET_DROPS",$2,$NF}' /proc/net/udp
  R tc -s qdisc show dev edge
  D tc -s qdisc show dev wg0
  D "$py" -B stability.py recover "$mode" "$dir"
  if [[ ${4:-buffers} == recovery ]]; then D "$py" -B stability.py recover "$mode" "$dir"; fi
  kill "$client" "$server" "$nginx"
  wait "$client" || true
  wait "$server" || true
  wait "$nginx" || true
done
echo STABILITY_LAB_OK
