#!/bin/bash
set -euo pipefail
iface=lv-de
peer=$(wg show "$iface" peers)
case "$(ip -o -4 addr show dev "$iface" | awk '{print $4}')" in
10.203.48.1/30) role=de ;;
10.203.48.2/30) role=nl ;;
*) echo "Unknown lv-de address" >&2; exit 1 ;;
esac
[[ -n $peer && $EUID == 0 ]]
apply() {
  ip link set dev "$iface" mtu 1280
  sysctl -qw "net.ipv4.conf.$iface.rp_filter=2"
  [[ $role == de ]] || return 0
  for family in 4 6; do
    if [[ $family == 4 ]]; then fw=iptables; src=10.203.48.2; target=1.1.1.1
    else fw=ip6tables; src=fd43:203:48::2; target=2606:4700:4700::1111; fi
    wan=$(ip -"$family" route get "$target" | awk 'NR==1 {for(i=1;i<NF;i++) if($i=="dev") print $(i+1)}')
    [[ -n $wan && $wan != "$iface" ]]
    if [[ $family == 6 ]]; then sysctl -qw "net.ipv6.conf.$wan.accept_ra=2" net.ipv6.conf.all.forwarding=1
    else sysctl -qw net.ipv4.ip_forward=1; fi
    ensure() { local table=$1 chain=$2; shift 2; "$fw" -w -t "$table" -C "$chain" "$@" 2>/dev/null || "$fw" -w -t "$table" -I "$chain" "$@"; }
    ensure filter FORWARD -i "$iface" -o "$wan" -s "$src" -j ACCEPT
    ensure filter FORWARD -i "$wan" -o "$iface" -d "$src" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    ensure nat POSTROUTING -o "$wan" -s "$src" -j MASQUERADE
  done
}
if [[ ${1:-} == apply ]]; then apply; exit; fi
install -m755 "$0" /usr/local/sbin/lastvn-de-repair
cat >/etc/systemd/system/lastvn-de-repair.service <<EOF
[Unit]
After=wg-quick@lv-de.service
PartOf=wg-quick@lv-de.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/lastvn-de-repair apply
[Install]
WantedBy=wg-quick@lv-de.service
EOF
systemctl daemon-reload
systemctl enable lastvn-de-repair.service
systemctl restart lastvn-de-repair.service
if [[ $role == nl ]]; then bash /root/de-link.sh enable; fi
echo "$role OK"
