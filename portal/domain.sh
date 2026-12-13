#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID == 0 && -f /etc/lastvn-central-de ]] || { echo DE_ROOT_REQUIRED; exit 1; }
if [[ ! -f /etc/lastvn-front/front.cfg ]]; then
    bash https.sh
fi
python3 -IB domain.py
