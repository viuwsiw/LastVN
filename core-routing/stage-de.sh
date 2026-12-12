#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
ip -o -4 addr | grep -q ' 213\.108\.21\.54/'
echo "NL active:"
systemctl list-units --plain --no-legend --state=active --type=service,timer,socket |
    awk '/^(lastvn|lastos|xray|nginx|mtg|mtproxy)/ {print $1}' | xargs echo
echo "NL commands:"
find /usr/local/sbin /usr/local/bin -maxdepth 1 -name 'last*' -printf '%f\n' | sort | xargs echo
tar -czf - stage-de.py activate-ru6.py | ssh -oBatchMode=yes -oStrictHostKeyChecking=yes -oConnectTimeout=8 root@92.243.74.67 '
    set -eu
    umask 077
    dir=$(mktemp -d)
    trap '\''rm -rf -- "$dir"'\'' EXIT
    tar -xzf - -C "$dir"
    flock /run/lastvn-stage-de.lock python3 -u "$dir/stage-de.py"
'
