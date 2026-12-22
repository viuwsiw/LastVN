#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
[[ $EUID = 0 ]]
ip -o -4 addr | grep -q ' 213\.108\.21\.54/'
exec 8>/run/lock/lastos-admin.lock
flock -w 30 8
de() {
    ssh -oBatchMode=yes -oStrictHostKeyChecking=yes -oConnectTimeout=10 root@92.243.74.67 "$@"
}
status=$(de 'test "$(cat /etc/lastvn-direct-ws/role)" = de || exit 1
if test -f /root/lastvn-de.done; then echo done; else echo ready; fi')
if [[ $status = done ]]; then
    de 'flock -w 30 /run/lock/lastos-admin.lock python3 -' < core-routing/export-de.py
    exit 0
fi
[[ $status = ready ]]
de 'if test -f /root/lastvn-de.busy; then echo DE_MIGRATION_BUSY; exit 1; fi'
echo DE_MIGRATION_START
work=$(mktemp -d /root/lastvn-transfer.XXXXXXXX)
paused=()
finish() {
    rc=$?
    trap - EXIT
    if (( rc && ${#paused[@]} )); then
        state=$(de 'if test -f /root/lastvn-de.done; then echo done; elif test -f /root/lastvn-de.busy; then echo busy; else echo stopped; fi') || state=unknown
        if [[ $state = stopped ]]; then
            systemctl enable --now "${paused[@]}"
            echo NL_RESTORED
        else
            echo "DE state: $state. NL sync paused to prevent concurrent writes."
        fi
    fi
    rm -rf -- "$work"
    exit "$rc"
}
trap finish EXIT
for service in lastvn-central-ws.timer lastvn-mail-routes.path lastvn-mail.service; do
    if systemctl is-active --quiet "$service"; then
        paused+=("$service")
        systemctl disable --now "$service"
    fi
done
systemctl stop lastvn-central-ws.service
mkdir "$work/data"
python3 - "$work/data" <<'PY'
from pathlib import Path
import runpy, sys
runpy.run_path("lastvn-de.py")["snapshot"](Path("/"),Path(sys.argv[1]))
PY
systemctl list-units --plain --no-legend --state=active --type=service | awk '{print $1}' > "$work/active"
printf '%s\n' "${paused[@]}" >> "$work/active"
cp core-routing/{activate-ru6,stage-de,central-ws,export-de,cutover-de}.py lastos-subscriptions.py "$work/"
tar -C "$work" -czf "$work/payload" data active activate-ru6.py stage-de.py central-ws.py export-de.py cutover-de.py lastos-subscriptions.py
hash=$(sha256sum "$work/payload" | cut -d' ' -f1)
de "set -eu
umask 077
dir=\$(mktemp -d /root/lastvn-cutover.XXXXXXXX)
cd \"\$dir\"
cat > payload
echo '$hash  payload' | sha256sum -c -
tar -xzf payload
rm payload
flock /run/lastvn-stage-de.lock python3 -u cutover-de.py" < "$work/payload"
echo "DE_CUTOVER_OK — links on DE: /root/lastvn-de-links.tsv"
