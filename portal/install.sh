#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
exec 9>/run/lock/lastos-admin.lock
flock -n 9
python3 -B build.py
python3 -B test.py
exec python3 -B install.py
