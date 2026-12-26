#!/bin/bash
set -eu
cd "$(dirname "$0")"
for node in de ru; do
    echo "TCP loopback $node"
    ./lab.sh exec -T "$node" python -B - /app/lastos-limits.py <../../core-routing/test_duplex.py
done
