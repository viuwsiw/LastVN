#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
target=/usr/local/sbin/lastos-limits
backup=/root/lastvn-duplex-backup
mode=duplex
if [[ ${2:-} == transport || $PWD == /root/lastvn-transport-backup ]]; then
    mode=transport
    backup=/root/lastvn-transport-backup
fi
if [[ ${2:-} == fair || $PWD == /root/lastvn-fair-v3-backup ]]; then
    mode=fair
    backup=/root/lastvn-fair-v3-backup
fi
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
if [[ $mode == transport ]]; then
    python3 -IB xray_errors.py
fi
# Only recover an explicitly failed unit. Leave intentionally stopped units alone.
if ! ready; then
    if [[ $mode == duplex && ${1:-check} == apply &&
          $(systemctl show -p ActiveState --value lastos-limits) == failed ]]; then
        systemctl show -p ExecStart --value lastos-limits | grep -F "$target serve" >/dev/null
        python3 -B test_duplex.py "$target" || { echo FAILED_UNIT_NEEDS_REVIEW; exit 1; }
        restart || { echo METER_RECOVERY_FAILED; exit 1; }
        echo METER_RECOVERED
    else
        echo METER_NOT_READY
        exit 1
    fi
fi
systemctl show -p ExecStart --value lastos-limits | grep -F "$target serve" >/dev/null
cp -p "$target" "$tmp/before"
if [[ $mode == transport ]]; then
    python3 -B duplex_patch.py "$tmp/before" "$tmp/duplex"
    if [[ -f $tmp/duplex ]]; then
        if python3 -B test_duplex.py "$tmp/before" > "$tmp/result"; then
            echo BUG_NOT_REPRODUCED
            exit 0
        fi
        cat "$tmp/result"
        [[ $(grep -c 'up-first OK' "$tmp/result") == 2 && $(grep -c 'down-first FAIL' "$tmp/result") == 2 ]] || { echo UNKNOWN_FAILURE; exit 1; }
    else
        cp "$tmp/before" "$tmp/duplex"
    fi
    python3 -B fair_patch.py "$tmp/duplex" "$tmp/new"
    if [[ ! -f $tmp/new ]]; then
        cp "$tmp/duplex" "$tmp/new"
    fi
    python3 -B test_duplex.py "$tmp/new"
    python3 -B test_fair.py "$tmp/new" --live --verify
    python3 -B test_parallel.py /usr/local/bin/xray "$tmp/new" 12
    if cmp -s "$tmp/before" "$tmp/new"; then
        echo TRANSPORT_CURRENT_NO_RESTART
        exit 0
    fi
    python3 -B ../test-de-meter.py "$tmp/new"
elif [[ $mode == fair ]]; then
    # At 1050 Mbps a 2 ms slice already exceeds the largest supported read (256 KiB).
    caps=$(python3 -c 'import json
items = json.load(open("/etc/lastos-limits.json")).values()
print(sum(0 < v.get("mbps", 0) < 1050 for v in items if not v.get("blocked")))')
    if [[ $caps == 0 ]]; then
        echo FAIR_NO_SMALL_CAP_SKIP_RESTART
        exit 0
    fi
    python3 -B fair_patch.py "$tmp/before" "$tmp/new"
    if [[ ! -f $tmp/new ]]; then
        python3 -B test_fair.py "$tmp/before" --live --verify
        python3 -B test_parallel.py /usr/local/bin/xray "$tmp/before" 12
        echo FAIR_ALREADY_INSTALLED
        exit 0
    fi
    echo BEFORE
    python3 -B test_fair.py "$tmp/before" --live
    echo AFTER
    python3 -B test_fair.py "$tmp/new" --live --verify
    python3 -B test_parallel.py /usr/local/bin/xray "$tmp/new" 12
    python3 -B ../test-de-meter.py "$tmp/new"

else
    python3 -B duplex_patch.py "$tmp/before" "$tmp/new"
    if [[ ! -f $tmp/new ]]; then
        python3 -B test_duplex.py "$tmp/before"
        echo DUPLEX_VERIFIED
        exit 0
    fi
    echo BEFORE
    if python3 -B test_duplex.py "$tmp/before" > "$tmp/result"; then
        echo BUG_NOT_REPRODUCED
        exit 0
    fi
    cat "$tmp/result"
    [[ $(grep -c 'up-first OK' "$tmp/result") == 2 && $(grep -c 'down-first FAIL' "$tmp/result") == 2 ]] || { echo UNKNOWN_FAILURE; exit 1; }
    echo AFTER
fi
if [[ $mode != transport ]]; then python3 -B test_duplex.py "$tmp/new"; fi
if [[ ${1:-check} == check ]]; then echo CHECK_ONLY; exit 0; fi
[[ ! -e $backup ]] || { echo EXISTING_BACKUP; exit 1; }
cmp -s "$tmp/before" "$target" || exit 1
chmod --reference="$target" "$tmp/new"
chown --reference="$target" "$tmp/new"
mkdir "$backup"
cp -p "$tmp/before" "$backup/original"
cp -p "$tmp/new" "$backup/installed"
install -m700 duplex.sh "$backup/duplex.sh"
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
