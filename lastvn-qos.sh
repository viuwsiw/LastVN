#!/usr/bin/env bash
# Experimental LastVN per-device tunnel QoS (direct XHTTP only).
set -euo pipefail
CONFIG=/usr/local/etc/xray/config.json
die(){ echo "Error: $*" >&2; exit 1; }
usage(){ echo "Usage: $0 plan CONFIG_OUT EMAIL:PORT EMAIL:PORT [...] | apply IFACE DOWN_MBIT UP_MBIT PORT PORT [...] | status IFACE | clear IFACE"; }
[[ $# -ge 1 ]] || { usage; exit 1; }
cmd=$1; shift
valid_port(){ [[ $1 =~ ^[0-9]{1,5}$ ]] && (( 10#$1 >= 1024 && 10#$1 <= 65535 )); }
if [[ $cmd == plan ]]; then
  [[ $# -ge 3 ]] || die "Need output path and two distinct clients"
  out=$1; shift
  [[ ! -e $out ]] || die "Output already exists"
  tmp=$(mktemp); trap 'rm -f "$tmp"' EXIT
  cp "$CONFIG" "$tmp"
  declare -A seen
  for entry in "$@"; do
    email=${entry%:*}; port=${entry##*:}
    valid_port "$port" || die "Invalid port $port"
    [[ -n $email && ! ${seen[$email]+yes} ]] || die "Duplicate or empty email"
    seen[$email]=1
    next=$(mktemp)
    if ! jq --arg email "$email" --argjson port "$((10#$port))" '
      if any(.inbounds[]; .port == $port) then error("Port already configured") else . end
      | ([.inbounds[] | select(.tag=="vless-xhttp-reality")][0] // error("Main inbound missing")) as $base
      | ($base.settings.clients | map(select(.email==$email))) as $clients
      | if ($clients|length)!=1 then error("Client not unique") else . end
      | .inbounds += [($base | .tag=("qos-"+($port|tostring)) | .port=$port | .settings.clients=$clients)]
    ' "$tmp" > "$next"; then rm -f "$next"; die "Cannot generate inbound"; fi
    mv "$next" "$tmp"
  done
  xray run -test -config "$tmp"
  (umask 077; set -o noclobber; cat "$tmp" > "$out")
  echo "Candidate saved to $out; live configuration unchanged."
  exit
fi
[[ $EUID == 0 ]] || die "Root required"
[[ $# -ge 1 ]] || die "Interface required"
iface=$1; shift
ip link show dev "$iface" >/dev/null
ifb=lvnqos0
case "$cmd" in
status)
  tc -s qdisc show dev "$iface"; tc -s class show dev "$iface"
  if ip link show "$ifb" >/dev/null 2>&1; then tc -s class show dev "$ifb"; fi
  ;;
clear)
  if tc qdisc show dev "$iface" | grep -q '^qdisc htb 71: root'; then tc qdisc del dev "$iface" root; fi
  if tc qdisc show dev "$iface" | grep -q '^qdisc ingress ffff:' && ip link show "$ifb" >/dev/null 2>&1; then tc qdisc del dev "$iface" ingress; fi
  if ip link show "$ifb" >/dev/null 2>&1; then ip link del "$ifb"; fi
  ;;
apply)
  [[ $# -ge 4 ]] || die "Need down/up rates and two or more ports"
  down=$1; up=$2; shift 2
  for rate in "$down" "$up"; do [[ $rate =~ ^[1-9][0-9]{0,4}$ ]] || die "Invalid Mbit rate"; done
  declare -A ports
  for p in "$@"; do valid_port "$p" || die "Invalid port"; [[ ! ${ports[$p]+yes} ]] || die "Duplicate port"; ports[$p]=1; done
  [[ $(tc qdisc show dev "$iface" | grep -c ' root ') == 1 ]] || die "Unsupported root qdisc"
  tc qdisc show dev "$iface" | grep -Eq '^qdisc (fq|fq_codel|pfifo_fast|noqueue) [^ ]+ root' || die "Existing custom/multiqueue qdisc; refusing to replace"
  ! tc qdisc show dev "$iface" | grep -Eq 'qdisc (ingress|clsact)' || die "Existing ingress rules"
  ! ip link show "$ifb" >/dev/null 2>&1 || die "IFB already exists"
  modprobe ifb
  ip link add "$ifb" type ifb
  cleanup(){ tc qdisc del dev "$iface" ingress 2>/dev/null || true; if tc qdisc show dev "$iface" | grep -q '^qdisc htb 71: root'; then tc qdisc del dev "$iface" root 2>/dev/null || true; fi; ip link del "$ifb" 2>/dev/null || true; }
  trap cleanup ERR
  ip link set "$ifb" up
  shape(){
    local dev=$1 rate=$2 field=$3 n=$# minor=10 share reserve proto port
    shift 3; n=$#
    reserve=$((rate/20)); (( reserve > 0 )) || reserve=1
    share=$(((rate-reserve)/n))
    (( share > 0 )) || die "Rate too low"
    tc qdisc replace dev "$dev" root handle 71: htb default 2
    tc class add dev "$dev" parent 71: classid 71:1 htb rate "${rate}mbit" ceil "${rate}mbit"
    tc class add dev "$dev" parent 71:1 classid 71:2 htb rate "${reserve}mbit" ceil "${rate}mbit" prio 0
    tc qdisc add dev "$dev" parent 71:2 fq_codel
    for port in "$@"; do
      tc class add dev "$dev" parent 71:1 classid "71:$minor" htb rate "${share}mbit" ceil "${rate}mbit" prio 1 quantum 1514
      tc qdisc add dev "$dev" parent "71:$minor" fq_codel
      for proto in ip ipv6; do
        tc filter add dev "$dev" parent 71: protocol "$proto" pref "$minor" flower ip_proto tcp "$field" "$port" classid "71:$minor"
      done
      minor=$((minor+1))
    done
  }
  # Validate rates before touching root.
  (( down > $# + 2 && up > $# + 2 )) || { cleanup; die "Rates too low"; }
  shape "$iface" "$down" src_port "$@"
  shape "$ifb" "$up" dst_port "$@"
  tc qdisc add dev "$iface" handle ffff: ingress
  for p in "$@"; do
    for proto in ip ipv6; do
      tc filter add dev "$iface" parent ffff: protocol "$proto" pref "$p" flower ip_proto tcp dst_port "$p" action mirred egress redirect dev "$ifb"
    done
  done
  trap - ERR
  echo "Temporary QoS applied. Inspect status and test both clients."
  ;;
*) usage; exit 1;;
esac
