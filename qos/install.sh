#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID == 0 && -f /etc/lastvn-central-de ]] || { echo "Run on LastOS DE as root"; exit 1; }
exec 9>/run/lastvn-hq-install.lock
flock -n 9
[[ ! -e /opt/lastvn-hq && ! -e /etc/systemd/system/lastvn-hq.service ]] || { echo "Already installed, run bash /opt/lastvn-hq/diagnose.sh"; exit 1; }
systemctl is-active lastos-limits
test -S /run/lastos-limits/control.sock || { echo METER_SOCKET_MISSING; exit 1; }
systemctl is-active xray
if ! command -v tc >/dev/null || ! command -v ss >/dev/null; then
    apt-get install -y --no-install-recommends --no-remove iproute2
fi
for tool in tc ip ss unshare python3; do
    command -v "$tool" >/dev/null || { echo "Missing $tool"; exit 1; }
done
if [[ ! -e /etc/lastvn-hq.json ]]; then install -m 600 policy.json /etc/lastvn-hq.json; fi
python3 -B hq.py check
# Resolve the exact config and prove installation, live changes and removal
# in a private network namespace before touching the host loopback.

probe() {
    unshare -n sh -ec '
      ip link set lo up
      tc qdisc add dev lo root handle ab00: htb
      tc class add dev lo parent ab00: classid ab00:1 htb rate 24000mbit quantum 65536
      tc qdisc add dev lo parent ab00:1 fq
      tc filter add dev lo parent ab00: protocol ip pref 256 flower ip_proto tcp dst_port 16100 classid ab00:1'
}
if ! probe; then
    for m in sch_htb sch_fq cls_flower; do modprobe "$m" || true; done
    if ! probe; then
        pkg="linux-modules-extra-$(uname -r)"
        if command -v apt-get && apt-cache show "$pkg" 2>/dev/null | grep '^Package:'; then
            apt-get install -y --no-install-recommends --no-remove "$pkg"
            modprobe sch_htb || true
        fi
        probe || { echo "Kernel needs HTB, flower, fq, NET_ADMIN and network namespaces"; exit 1; }
    fi
fi
unshare -n sh -ec 'ip link set lo up; python3 -B hq.py probe'
python3 -B -c 'import hq; hq.require(hq.roots()[0]["kind"]=="noqueue","Foreign lo qdisc")'
if [[ ${1:-} == --check ]]; then echo HQ_PROBE_OK; exit; fi
install -d -m 755 /opt/lastvn-hq
trap 'bash remove.sh' ERR
install -m 755 hq.py metrics.py governor.py observe.sh remove.sh diagnose.sh /opt/lastvn-hq/
install -m 644 lastvn-hq.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now lastvn-hq.service
for i in {1..100}; do
    if [[ -f /run/lastvn-hq/ready ]] && systemctl is-active --quiet lastvn-hq; then
        echo DE_HQ_OK
        exit 0
    fi
    sleep .2
done
journalctl -u lastvn-hq -n 12 --no-pager
false
