#!/usr/bin/env bash
# LastVN device-aware QoS, direct XHTTP. Run as root; temporary tc rules.
set -Eeuo pipefail
umask 077
D=/root/lastvn-device-qos
C=/usr/local/etc/xray/config.json
X=/usr/local/bin/xray
S=/usr/local/etc/xray/lastvn.env
IFB=lvndevifb0
die(){ echo "Error: $*" >&2; exit 1; }
[[ $EUID == 0 ]] || die "Run as root"
cmd=${1:-status}; shift || true
case "$cmd" in
prepare)
  [[ ! -e $D ]] || die "Working directory already exists: $D"
  [[ $# -ge 2 && $# -le 32 ]] || die "prepare NAME NAME [NAME ...]"
  [[ -f $C && -f $S && -x $X ]] || die "LastVN not installed"
  for n in "$@"; do [[ $n =~ ^[A-Za-z0-9_.-]+$ ]] || die "Invalid device name"; done
  [[ $(printf '%s\n' "$@" | sort -u | wc -l) == $# ]] || die "Duplicate names"
  stage=$(mktemp -d /root/.lastvn-device-qos.XXXXXX)
  trap 'rm -rf "$stage"' EXIT
  cp -p "$C" "$stage/original.json"
  cp "$C" "$stage/config.json"
  # Read only required values rather than executing the state file.
  get(){ sed -n "s/^$1=//p" "$S" | head -1; }
  host=$(get SERVER_IP); sni=$(get SNI); pbk=$(get PUBLIC_KEY); sid=$(get SHORT_ID); path=$(get XHTTP_PATH)
  [[ -n $host && -n $sni && -n $pbk && -n $sid && -n $path ]] || die "Incomplete LastVN state"
  if [[ $host == *:* && $host != \[*\] ]]; then host="[$host]"; fi
  uri(){ jq -rn --arg v "$1" '$v|@uri'; }
  extra=$(uri '{"xmux":{"maxConnections":8,"cMaxReuseTimes":0,"hMaxRequestTimes":"600-900","hMaxReusableSecs":"1800-3000"}}')
  port=18443
  for n in "$@"; do
    while jq -e --argjson p "$port" 'any(.inbounds[]; .port==$p)' "$stage/config.json" >/dev/null || [[ -n $(ss -Hlt "sport = :$port") ]]; do
      port=$((port+1)); ((port<=65535)) || die "No ports available"
    done
    id=$("$X" uuid)
    jq --arg id "$id" --arg name "$n" --argjson p "$port" '
      ([.inbounds[] | select(.tag=="vless-xhttp-reality")][0] // error("Main direct XHTTP inbound missing")) as $base
      | .inbounds += [($base | .tag=("device-qos-"+($p|tostring)) | .port=$p | .settings.clients=[{id:$id,email:("device-qos-"+$name)}])]
    ' "$stage/config.json" > "$stage/next.json"
    mv "$stage/next.json" "$stage/config.json"
    printf '%s %s\n' "$n" "$port" >> "$stage/devices"
    printf 'vless://%s@%s:%s?encryption=none&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=xhttp&path=%s&mode=stream-up&extra=%s#%s\n' "$id" "$host" "$port" "$sni" "$pbk" "$sid" "$(uri "$path")" "$extra" "$(uri "LastVN-$n")" >> "$stage/profiles.txt"
    port=$((port+1))
  done
  "$X" run -test -c "$stage/config.json"
  mv "$stage" "$D"
  trap - EXIT
  echo "Candidate ready. Original VPN unchanged. Profiles are private: $D/profiles.txt"
  cat "$D/devices"
  ;;
activate)
  [[ -f $D/config.json && -f $D/original.json ]] || die "Run prepare first"
  cmp -s "$C" "$D/original.json" || die "Live config changed since prepare; refusing to overwrite"
  "$X" run -test -c "$D/config.json"
  # Match original ownership and permissions, replace atomically.
  tmp=$(mktemp /usr/local/etc/xray/.device-qos.XXXXXX)
  cp --preserve=mode,ownership "$C" "$tmp"
  cat "$D/config.json" > "$tmp"
  mv "$tmp" "$C"
  if ! systemctl restart xray || ! systemctl is-active --quiet xray; then
    cp -p "$D/original.json" "$C"
    systemctl restart xray || true
    die "Activation failed; original config restored"
  fi
  echo "Activated; allow listed TCP ports in local and provider firewall if needed."
  cat "$D/devices"
  ;;
qos)
  [[ $# == 2 ]] || die "qos DOWN_MBIT UP_MBIT"
  [[ -f $D/devices ]] || die "Run prepare and activate first"
  [[ ! -e $D/interface ]] || die "Already configured; run clear first"
  cmp -s "$C" "$D/config.json" || die "Activate candidate before QoS"
  down=$1; up=$2
  for r in "$down" "$up"; do [[ $r =~ ^[1-9][0-9]{0,4}$ ]] || die "Invalid rate"; done
  mapfile -t ports < <(awk '{print $2}' "$D/devices")
  count=${#ports[@]}
  (( count>=2 && down>=count && up>=count )) || die "Rate too low"
  route_dev(){ ip "$1" route get "$2" 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1);exit}}'; }
  v4=$(route_dev -4 1.1.1.1 || true)
  v6=$(route_dev -6 2606:4700:4700::1111 || true)
  dev=${v4:-$v6}
  [[ -n $dev && ( -z $v6 || $v6 == "$dev" ) ]] || die "Separate WAN interfaces unsupported"
  tc -j qdisc show dev "$dev" | jq -e 'length>0 and all(.[]; .handle=="0:" and (.kind=="mq" or .kind=="fq" or .kind=="fq_codel" or .kind=="pfifo_fast" or .kind=="noqueue"))' >/dev/null || die "Existing custom qdisc; clear previous LastVN QoS first"
  ! ip link show "$IFB" >/dev/null 2>&1 || die "IFB exists"
  modprobe ifb 2>/dev/null || true
  made_ifb=0; made_root=0; made_ingress=0; ok=0
  cleanup(){
    if (( ! ok )); then
      if ((made_ingress)); then tc qdisc del dev "$dev" ingress || true; fi
      if ((made_root)); then tc qdisc del dev "$dev" root || true; fi
      if ((made_ifb)); then ip link del "$IFB" || true; fi
      rm -f "$D/interface"
    fi
  }
  trap cleanup EXIT
  ip link add "$IFB" type ifb; made_ifb=1
  ip link set "$IFB" up
  shape(){
    local iface=$1 rate=$2 field=$3 share=$(( $2 / count )) class=10 proto port
    tc class add dev "$iface" parent 73: classid 73:1 htb rate "${rate}mbit" ceil "${rate}mbit"
    for port in "${ports[@]}"; do
      tc class add dev "$iface" parent 73:1 classid "73:$class" htb rate "${share}mbit" ceil "${rate}mbit" prio 0 quantum 15140
      tc qdisc add dev "$iface" parent "73:$class" fq_codel
      for proto in ip ipv6; do
        tc filter add dev "$iface" parent 73: protocol "$proto" pref "$class" flower ip_proto tcp "$field" "$port" classid "73:$class"
      done
      class=$((class+1))
    done
  }
  # Unclassified traffic bypasses the HTB classes; only tunnel ports are shaped.
  tc qdisc replace dev "$dev" root handle 73: htb default 0; made_root=1
  shape "$dev" "$down" src_port
  tc qdisc add dev "$IFB" root handle 73: htb default 0
  shape "$IFB" "$up" dst_port
  tc qdisc add dev "$dev" handle ffff: ingress; made_ingress=1
  pref=10
  for port in "${ports[@]}"; do
    for proto in ip ipv6; do
      tc filter add dev "$dev" parent ffff: protocol "$proto" pref "$pref" flower ip_proto tcp dst_port "$port" action mirred egress redirect dev "$IFB"
    done
    pref=$((pref+1))
  done
  printf '%s\n' "$dev" > "$D/interface"
  ok=1
  echo "Device QoS active. Test with NEW profiles. Rate down=$down up=$up Mbit/s."
  ;;
status)
  if [[ -f $D/interface ]]; then
    read -r dev < "$D/interface"
    tc -s class show dev "$dev"
    tc -s class show dev "$IFB"
  else echo "QoS not recorded as active"; fi
  ;;
clear)
  [[ -f $D/interface ]] || exit 0
  read -r dev < "$D/interface"
  tc qdisc show dev "$dev" | grep -q '^qdisc htb 73: root' || die "Root queue changed"
  tc filter show dev "$dev" ingress | grep -q "$IFB" || die "Ingress rules changed"
  tc qdisc del dev "$dev" ingress
  tc qdisc del dev "$dev" root
  ip link del "$IFB"
  rm -f "$D/interface"
  ;;
restore)
  [[ ! -e $D/interface ]] || die "Clear QoS first"
  cmp -s "$C" "$D/config.json" || die "Live config changed; refusing to overwrite"
  cp -p "$D/original.json" "$C"
  systemctl restart xray
  ;;
*) die "prepare NAME NAME | activate | qos DOWN_MBIT UP_MBIT | status | clear | restore";;
esac
