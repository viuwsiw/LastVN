#!/bin/bash
set -eu
cd "$(dirname "$0")"
umask 077
if ! test -s .key; then openssl rand -hex 32 >.key; fi
LAB_KEY=$(cat .key)
export LAB_KEY
dc() { docker compose -p lastvn-dual-lab -f compose.yaml "$@"; }
case "${1:-}" in
  up)
    install -m 644 ../../database/schema.sql schema.sql
    chmod 644 de.sql ru.sql
    python3 -m pip download --only-binary=:all: --python-version 3.13 \
        --platform manylinux2014_x86_64 --implementation cp --abi cp313 \
        --require-hashes -r requirements.txt -d wheels
    docker build -t lastvn-stage-pg:17 -f Dockerfile.pg .
    dc build de
    dc up -d --wait --pull never
    ;;
  de|ru) node=$1; shift; dc exec -T "$node" lastos --lab "$@" ;;
  batch-test) dc exec -T sync python -B - "$(cat ../../database/schema.sql de.sql)" "$(cat ru.sql)" <test_batch.py ;;
  test) python3 -E test.py ;;
  *) dc "$@" ;;
esac
