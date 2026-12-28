#!/bin/bash
# Read-only sampling on LastOS DE. No service changes or traffic generation.
set -eu
umask 077
file=$(mktemp)
trap 'rm -f -- "$file"' EXIT
curl -q -fsSL --proto '=https' --proto-redir '=https' --max-time 40 --retry 2 \
  https://raw.githubusercontent.com/viuwsiw/LastVN/ceb27b220140b5cbe3f20ae004caa688039ad918/qos/load_audit.py -o "$file"
echo "ff0a7bde9cac38f83712e9bc4b34d1656589864fc27973e09cc0b26675a47238  $file" | sha256sum -c -
python3 -IB "$file" --seconds 120 "$@"
