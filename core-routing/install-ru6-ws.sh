#!/usr/bin/env bash
# Run on NL. The existing verified NL -> DE/RU SSH trust is reused.
set -euo pipefail
cd "$(dirname "$0")"
ip -6 -o addr | grep -F ' 2a0b:4140:8dd6::2/' >/dev/null
exec 9>/run/lastvn-ru6-install.lock
flock -x 9
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
node() {
  local role=$1
  shift
  if [[ $role == nl ]]; then "$@"; return; fi
  local address=92.243.74.67
  [[ $role != ru ]] || address=193.233.250.22
  local command
  printf -v command '%q ' "$@"
  ssh -o StrictHostKeyChecking=yes -o BatchMode=yes -o ConnectTimeout=8 "root@$address" "$command"
}
for role in ru de; do
  tar -cf - ru6.py ru6-ws.py ru6-node.sh activate-ru6.py sites.json | node "$role" bash -c 'umask 077; mkdir -p /root/lastvn-ru6-code && cd /root/lastvn-ru6-code && tar -xf -'
done
remote=/root/lastvn-ru6-code
for role in ru de nl; do
  dir=$remote
  [[ $role != nl ]] || dir=$PWD
  node "$role" bash "$dir/ru6-node.sh" "$role" key > "$tmp/$role"
done
python3 - "$tmp" > "$tmp/nodes" <<'PY'
import json,sys
from pathlib import Path
addresses=dict(nl="2a0b:4140:8dd6::2",de="2a0b:4140:4009::2",ru="2a14:a084:20ad::2")
print(json.dumps({r:dict(address=a,public=(Path(sys.argv[1])/r).read_text().strip()) for r,a in addresses.items()}))
PY
for role in ru de nl; do
  dir=$remote
  [[ $role != nl ]] || dir=$PWD
  node "$role" bash "$dir/ru6-node.sh" "$role" up < "$tmp/nodes"
done
for role in de nl; do
  # The address family requested from the RU egress is selected by the destination hostname.
  for family in 4 6; do
    testurl=https://api4.ipify.org
    expected=193.233.250.22
    if [[ $family == 6 ]]; then testurl=https://api6.ipify.org; expected=2a14:a084:20ad::2; fi
    actual=$(node "$role" curl -fsS --noproxy '' --proxy 'socks5h://[fd42:4c56:72::1]:11086' --max-time 12 --retry 3 --retry-all-errors "$testurl")
    [[ $actual == "$expected" ]] || { echo "$role IPv$family: unexpected egress $actual" >&2; exit 1; }
    echo "$role -> RU IPv$family OK ($actual)"
  done
  node "$role" wg show lv-ru6 latest-handshakes
  node "$role" ping -6 -n -c 4 -W 2 fd42:4c56:72::1 || true
done
node de python3 "$remote/activate-ru6.py" de
python3 activate-ru6.py nl
echo RU6_WSS_OK
