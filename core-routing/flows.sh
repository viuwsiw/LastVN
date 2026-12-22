#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
target=/usr/local/sbin/lastos-limits
backup=/root/lastvn-flows-backup
mode=flows
[[ $EUID == 0 && -f /etc/lastvn-central-de && -f "$target" && ! -L "$target" ]] || { echo DE_ONLY; exit 1; }
exec 9>/run/lock/lastos-admin.lock
flock -n 9 || { echo ADMIN_BUSY; exit 1; }
umask 077
tmp=$(mktemp -d /usr/local/sbin/.duplex.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
ready(){
    systemctl is-active --quiet lastos-limits &&
    [[ -S /run/lastos-limits/control.sock ]] &&
    [[ -n $(ss -Hlt 'sport = :16099') ]]
}
restart(){
    systemctl restart lastos-limits || return 1
    for _ in {1..30}; do
        if ready; then sleep 1; ready && return 0; fi
        sleep .5
    done
    return 1
}
restore(){
    cp -p "$backup/original" "$tmp/restore"
    mv -f "$tmp/restore" "$target"
    if restart; then
        mv "$backup" "$backup.restored.$(date +%s)"
        echo "${mode^^}_ROLLBACK_OK"
    else
        echo CHECK_LASTOS_LIMITS
        return 1
    fi
}
case "${1:-check}" in
rollback)
    cmp -s "$backup/installed" "$target" || { echo VERSION_CHANGED; exit 1; }
    restore
    exit ;;
check|apply) ;;
*) exit 2 ;;
esac
ready || { echo METER_NOT_READY; exit 1; }
systemctl show -p ExecStart --value lastos-limits | grep -F "$target serve" >/dev/null
cp -p "$target" "$tmp/before"
python3 -B flow_networks.py "$tmp/before" "$tmp/new"
[[ -f $tmp/new ]] || { echo FLOWS_ALREADY_INSTALLED; exit 0; }
python3 -B -c 'import json
ports=[v["port"] for v in json.load(open("/etc/lastos-limits.json")).values()]
if not ports or len(set(ports))!=len(ports) or not all(16100<=p<17100 for p in ports): raise SystemExit("Unexpected meter ports")'
python3 -B test_flows.py "$tmp/new"
python3 -B test_parallel.py /usr/local/bin/xray "$tmp/new" 12
python3 -B test_duplex.py "$tmp/new"
if [[ ${1:-check} == check ]]; then echo CHECK_ONLY; exit 0; fi
[[ ! -e $backup ]] || { echo EXISTING_BACKUP; exit 1; }
cmp -s "$tmp/before" "$target" || exit 1
chmod --reference="$target" "$tmp/new"
chown --reference="$target" "$tmp/new"
mkdir "$backup"
cp -p "$tmp/before" "$backup/original"
cp -p "$tmp/new" "$backup/installed"
install -m700 flows.sh "$backup/flows.sh"
# Keep the rollback entry point independent of the extracted archive.
trap 'trap - INT TERM HUP; restore; exit 1' INT TERM HUP
mv -f "$tmp/new" "$target"
if ! restart; then
    trap - INT TERM HUP
    restore
    exit 1
fi
trap - INT TERM HUP
echo "DE_${mode^^}_OK"
