#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
command -v iperf3
# New network namespace, no traffic leaves this host.
exec unshare -n python3 -Bu smoke.py
