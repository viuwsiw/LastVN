#!/bin/bash
set -eu
cd "$(dirname "$0")"
status=0
bash duplex.sh apply fair || status=$?
if ((status)); then
    echo "FAIR_UPDATE_FAILED $status"
fi
python3 -B mixed_check.py
exit "$status"
