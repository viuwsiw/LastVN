#!/bin/bash
set -eu
cd "$(dirname "$0")"
status=0
bash duplex.sh apply || status=$?
if ((status)); then
    echo "DUPLEX_APPLY_FAILED $status"
fi
python3 -B pathcheck.py
exit "$status"
