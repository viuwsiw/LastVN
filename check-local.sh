#!/usr/bin/env bash
# Run in a disposable checkout, with a virtual environment on PATH.
set -euo pipefail
cd "$(dirname "$0")"
bash -n lastvn.sh
python3 -IB portal/entry_fix.py check
for module in control qos core-routing inventory mtproto; do
  echo "== $module"
  (cd "$module"; python3 -B -m unittest discover -v -p 'test*.py')
done
python3 -B -m unittest discover -v -s mail
python3 -B -m unittest discover -v -p 'test*.py'
(
  cd portal
  tests=()
  for file in test*.py; do
    if [[ $file != test_front.py ]]; then tests+=("$file"); fi
  done
  python3 -B -m unittest -v "${tests[@]}"
  python3 -B test_front.py "${HAPROXY:-haproxy}"
)
(cd database/vpn; python3 -B -m unittest -v test_compat; python3 -B test_pg.py)
