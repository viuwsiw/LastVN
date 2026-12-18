#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID == 0 && -f /etc/lastvn-central-de ]] || { echo DE_ONLY; exit 1; }
for unit in lastos-limits xray lastvn-front nginx; do
    echo "$unit $(systemctl is-active "$unit" || true)"
done
python3 -IB xray_errors.py
status=0
bash duplex.sh "${1:-check}" || status=$?
if [[ ${1:-check} == apply ]]; then
    echo "START CLIENT UPLOAD NOW (60 s)"
    python3 -B upload_watch.py
fi
exit "$status"
