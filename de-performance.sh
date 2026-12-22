#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
prepare() {
    python3 - "$1" de-meter.patch <<'PY'
import re, sys
from pathlib import Path
target = Path(sys.argv[1])
data = target.read_text()
changes = set()
hunks = re.split(r'^@@ .*?@@.*?\n', Path(sys.argv[2]).read_text(), flags=re.M)[1:]
assert len(hunks) == 4
for hunk in hunks:
    lines = hunk.splitlines(True)
    old, new = (''.join(line[1:] for line in lines if line[0] in (' ', sign)) for sign in '-+')
    if data.count(old) == 1 and new not in data:
        changes.add('old')
        data = data.replace(old, new)
    elif data.count(new) == 1 and old not in data:
        changes.add('new')
    else:
        sys.exit("Unrecognized meter version, stopping")
if len(changes) != 1:
    sys.exit("Partial update detected")
compile(data, str(target), "exec")
if 'old' in changes:
    target.write_text(data)
PY
}
if [[ ${1:-} == --check ]]; then
    tmp=$(mktemp)
    trap 'rm -f "$tmp"' EXIT
    cp "$2" "$tmp"
    prepare "$tmp"
    python3 test-de-meter.py "$tmp"
    exit
fi
[[ $EUID == 0 && -f /etc/lastvn-central-de ]] || { echo "Run on DE as root"; exit 1; }
exec 9>/run/lastos-de-performance.lock
flock -n 9
target=/usr/local/sbin/lastos-limits
ready() {
    systemctl is-active --quiet lastos-limits.service &&
    [[ -S /run/lastos-limits/control.sock ]] &&
    ss -H -ltn 'sport = :16099' | grep -q .
}
wait_ready() {
    for i in {1..30}; do
        if ready; then sleep 1; ready && return 0; fi
        sleep .5
    done
    return 1
}
[[ -f $target && ! -L $target ]] && ready || { echo DE_METER_NOT_READY; exit 1; }
tmp=$(mktemp /usr/local/sbin/.lastos-meter.XXXXXX)
trap 'rm -f "$tmp"' EXIT
cp -p "$target" "$tmp"
prepare "$tmp"
if ! cmp -s "$target" "$tmp"; then
    backup=$(mktemp -d /root/de-meter.XXXXXXXX)
    cp -p "$target" "$backup/lastos-limits"
    echo "Backup $backup"
    mv -f "$tmp" "$target"
    if ! systemctl restart lastos-limits.service || ! wait_ready; then
        cp -p "$backup/lastos-limits" "$tmp"
        mv -f "$tmp" "$target"
        systemctl restart lastos-limits.service
        wait_ready && echo DE_METER_ROLLED_BACK
        exit 1
    fi
fi
# Relative CPU shares only. Respect explicit operator settings and host quotas.
for unit in lastos-limits xray lastvn-ws lastvn-direct-ws lastvn-ru6-ws nginx; do
    systemctl is-active --quiet "$unit.service" || continue
    weight=$(systemctl show "$unit.service" -p CPUWeight --value)
    if [[ $weight == '[not set]' || $weight == 100 || -z $weight ]]; then
        systemctl set-property "$unit.service" CPUWeight=1000 || echo "CPUWeight unchanged $unit"
    fi
done
ready
echo "DE_METER_OK target=1000Mbps CPUs=$(nproc) TCP=$(sysctl -n net.ipv4.tcp_congestion_control)"
