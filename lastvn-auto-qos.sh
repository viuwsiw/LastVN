#!/usr/bin/env bash
# LastVN automatic link-level QoS. Temporary; no changes to Xray.
set -Eeuo pipefail
IFB=lvnautoifb0
STATE=/run/lastvn-auto-qos.interface
die(){ echo "Error: $*" >&2; exit 1; }
[[ $EUID == 0 ]] || die "Run as root"
for bin in ip tc jq; do command -v "$bin" >/dev/null || die "Missing $bin"; done
route_dev(){ ip "$1" route get "$2" 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1);exit}}'; }
cmd=${1:-status}
if [[ $cmd == status || $cmd == clear ]]; then
  [[ -f $STATE ]] || { echo "Automatic QoS is not recorded as active"; exit 0; }
  read -r iface < "$STATE"
  if [[ $cmd == status ]]; then
    tc -s qdisc show dev "$iface"
    tc -s qdisc show dev "$IFB"
    exit
  fi
  # Only remove the queues created by this module.
  tc qdisc show dev "$iface" | grep -q '^qdisc cake 72: root' || die "Root changed externally; inspect before clearing"
  tc filter show dev "$iface" ingress | grep -q "$IFB" || die "Ingress changed externally; inspect before clearing"
  tc qdisc del dev "$iface" ingress
  tc qdisc del dev "$iface" root
  ip link del "$IFB"
  rm -f "$STATE"
  echo "QoS removed; kernel default root qdisc restored"
  exit
fi
[[ $cmd == apply ]] || die "Usage: $0 apply [EGRESS_MBIT INGRESS_MBIT] | status | clear"
[[ ! -e $STATE ]] || die "Already configured; clear first"
egress=${2:-900}; ingress=${3:-900}
for r in "$egress" "$ingress"; do [[ $r =~ ^[1-9][0-9]{0,4}$ ]] || die "Rate must be a positive integer in Mbit/s"; done
v4=$(route_dev -4 1.1.1.1 || true)
v6=$(route_dev -6 2606:4700:4700::1111 || true)
iface=${4:-${v4:-$v6}}
[[ -n $iface && $iface != lo ]] || die "Cannot determine WAN interface"
if [[ -n $v4 && -n $v6 && $v4 != "$v6" ]]; then die "IPv4 and IPv6 use different interfaces; manual setup required"; fi
ip link show dev "$iface" >/dev/null
# Refuse to overwrite non-default or custom tc configurations.
tc -j qdisc show dev "$iface" | jq -e 'length > 0 and all(.[]; .handle == "0:" and (.kind == "mq" or .kind == "fq" or .kind == "fq_codel" or .kind == "pfifo_fast" or .kind == "noqueue"))' >/dev/null || die "Existing non-default qdisc or ingress rules; inspect tc first"
! ip link show "$IFB" >/dev/null 2>&1 || die "IFB name already in use"
modprobe sch_cake 2>/dev/null || true
modprobe ifb 2>/dev/null || true
modprobe act_mirred 2>/dev/null || true
modprobe cls_matchall 2>/dev/null || true
made_ifb=0; made_root=0; made_ingress=0; success=0
cleanup(){
  if (( success == 0 )); then
    if (( made_ingress )); then tc qdisc del dev "$iface" ingress 2>/dev/null || true; fi
    if (( made_root )); then tc qdisc del dev "$iface" root 2>/dev/null || true; fi
    if (( made_ifb )); then ip link del "$IFB" 2>/dev/null || true; fi
    rm -f "$STATE"
  fi
}
trap cleanup EXIT
ip link add "$IFB" type ifb
made_ifb=1
ip link set "$IFB" up
# Both sides of a proxy carry traffic to clients and to Internet endpoints.
# Triple-isolate balances visible source/destination hosts and individual flows.
tc qdisc add dev "$IFB" root handle 72: cake bandwidth "${ingress}mbit" besteffort triple-isolate ingress
tc qdisc replace dev "$iface" root handle 72: cake bandwidth "${egress}mbit" besteffort triple-isolate
made_root=1
tc qdisc add dev "$iface" handle ffff: ingress
made_ingress=1
tc filter add dev "$iface" parent ffff: protocol all pref 10 matchall action mirred egress redirect dev "$IFB"
printf '%s\n' "$iface" > "$STATE"
success=1
echo "QoS active on $iface: egress=$egress Mbit/s, ingress=$ingress Mbit/s"
echo "All visible hosts and flows are classified automatically. No Xray changes."
echo "Temporary until reboot; use $0 status or $0 clear."
tc -s qdisc show dev "$iface"
tc -s qdisc show dev "$IFB"
