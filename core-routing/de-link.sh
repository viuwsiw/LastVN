#!/usr/bin/env bash
set -euo pipefail
umask 077
[[ $EUID == 0 ]]
dir=/etc/lastvn-de
wgdir=/etc/wireguard
iface=lv-de
unit=wg-quick@$iface
install -d -m700 "$dir"
exec 9>"$dir/lock"
flock -x 9
usage(){ echo "init | de NL_PUBLIC_KEY | nl DE_IP DE_PUBLIC_KEY | enable | disable" >&2; exit 2; }
case ${1:-} in
init)
  command -v wg-quick >/dev/null || { apt-get update && apt-get install -y wireguard-tools iptables; }
  if [[ ! -s $dir/key ]]; then wg genkey > "$dir/key.tmp"; mv "$dir/key.tmp" "$dir/key"; fi
  wg pubkey < "$dir/key"
  ;;
de|nl)
  role=$1
  [[ -s $dir/key ]] || { echo "Сначала init" >&2; exit 1; }
  peer=${!#}
  [[ $peer =~ ^[A-Za-z0-9+/]{43}=$ ]] || usage
  tmp=$(mktemp "$dir/config.XXXXXX")
  trap 'rm -f "$tmp"' EXIT
  if [[ $role == de ]]; then
    [[ $# == 2 ]] || usage
    cat > "$tmp" <<EOF
[Interface]
Address = 10.203.48.1/30, fd43:203:48::1/126
ListenPort = 51875
EOF
    for family in 4 6; do
      if [[ $family == 4 ]]; then fw=iptables; src=10.203.48.2/32; else fw=ip6tables; src=fd43:203:48::2/128; fi
      wan=$(ip -"$family" route show default | awk '{for(i=1;i<NF;i++) if($i=="dev"){print $(i+1);exit}}')
      [[ -n $wan ]] || { echo "DE: нужен внешний маршрут IPv$family" >&2; exit 1; }
      for spec in "filter FORWARD -i %i -o $wan -s $src" "filter FORWARD -i $wan -o %i -d $src -m conntrack --ctstate ESTABLISHED,RELATED" "nat POSTROUTING -o $wan -s $src"; do
        read -r table chain args <<< "$spec"
        target=ACCEPT; [[ $table != nat ]] || target=MASQUERADE
        echo "PostUp = $fw -w -t $table -I $chain $args -j $target"
        echo "PostDown = $fw -w -t $table -D $chain $args -j $target"
      done
      echo "PostUp = $fw -w -I INPUT -i %i -j DROP"
      echo "PostDown = $fw -w -D INPUT -i %i -j DROP"
      if [[ $family == 6 ]]; then
        echo "PreUp = sysctl -qw net.ipv6.conf.$wan.accept_ra=2"
      fi
    done >> "$tmp"
    echo "PreUp = sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1" >> "$tmp"
    allowed="10.203.48.2/32, fd43:203:48::2/128"
  else
    [[ $# == 3 ]] || usage
    python3 -c 'import ipaddress,sys; assert ipaddress.IPv4Address(sys.argv[1]).is_global' "$2"
    cat > "$tmp" <<EOF
[Interface]
Address = 10.203.48.2/30, fd43:203:48::2/126
Table = 51875
PostUp = ip -4 rule add pref 10875 fwmark 51875 table 51875
PostUp = ip -6 rule add pref 10875 fwmark 51875 table 51875
PostUp = ip -4 rule add pref 10876 oif %i table 51875
PostUp = ip -6 rule add pref 10876 oif %i table 51875
PostDown = ip -4 rule del pref 10876 oif %i table 51875
PostDown = ip -6 rule del pref 10876 oif %i table 51875
PostDown = ip -4 rule del pref 10875 fwmark 51875 table 51875
PostDown = ip -6 rule del pref 10875 fwmark 51875 table 51875
EOF
    allowed="0.0.0.0/0, ::/0"
  fi
  printf 'PrivateKey = %s\n\n[Peer]\nPublicKey = %s\nAllowedIPs = %s\n' "$(cat "$dir/key")" "$peer" "$allowed" >> "$tmp"
  if [[ $role == nl ]]; then printf 'Endpoint = %s:51875\nPersistentKeepalive = 25\n' "$2" >> "$tmp"; fi
  dest=$wgdir/$iface.conf
  if [[ -e $dest ]] && ! cmp -s "$tmp" "$dest"; then echo "$dest уже занят другой конфигурацией" >&2; exit 1; fi
  install -m600 "$tmp" "$dest"
  systemctl enable --now "$unit"
  ;;
enable|disable)
  if [[ $1 == enable ]]; then
    systemctl is-active --quiet "$unit"
    curl -4fsS --interface "$iface" --max-time 10 https://api.ipify.org >/dev/null
    curl -6fsS --interface "$iface" --max-time 10 https://api64.ipify.org >/dev/null
  fi
  python3 - "$1" <<'PY'
import os,json,subprocess,sys,tempfile
from pathlib import Path
enable=sys.argv[1]=="enable"
changes={}
def replace(p,b):
    s=p.stat()
    with tempfile.NamedTemporaryFile(dir=p.parent,delete=False) as f:
        os.fchown(f.fileno(),s.st_uid,s.st_gid)
        os.fchmod(f.fileno(),s.st_mode & 0o777)
        f.write(b)
    os.replace(f.name,p)
for p in map(Path,["/usr/local/etc/xray/config.json","/etc/lastos-limits-egress.json"]):
    if not p.exists() and p.name.startswith("lastos"): continue
    old=p.read_bytes()
    cfg=json.loads(old)
    tags={o.get("tag"):o for o in cfg["outbounds"]}
    assert "ru-v4" in tags and tags["direct"]["protocol"]=="freedom","Нужна установленная политика NL/RU"
    direct=tags["direct"]
    sock=direct.setdefault("streamSettings",{}).setdefault("sockopt",{})
    assert sock.get("mark",0) in (0,51875),"Существующая метка несовместима"
    if enable == (sock.get("mark")==51875): continue
    if enable: sock["mark"]=51875
    else: del sock["mark"]
    data=json.dumps(cfg,indent=2).encode()
    with tempfile.NamedTemporaryFile(suffix=".json") as f:
        f.write(data); f.flush()
        subprocess.run(["/usr/local/bin/xray","run","-test","-c",f.name],check=True)
    changes[p]=(old,data)
units=[u for u in ["lastos-limits","xray"] if subprocess.run(["systemctl","is-active","--quiet",u]).returncode==0]
if changes:
    try:
        for p,(_,data) in changes.items(): replace(p,data)
        for u in units: subprocess.run(["systemctl","restart",u],check=True)
    except BaseException:
        for p,(old,_) in changes.items(): replace(p,old)
        for u in units: subprocess.run(["systemctl","restart",u])
        raise
PY
  ;;
*) usage;;
esac
