#!/bin/bash
set -eu
cd "$(dirname "$0")"
umask 077
test -s .key || openssl rand -hex 32 >.key
test -s .ru-key || openssl rand -hex 32 >.ru-key
LAB_KEY=$(cat .key)
RU_KEY=$(cat .ru-key)
export LAB_KEY RU_KEY
dc() { docker compose -p lastvn-single-lab -f compose.yaml "$@"; }
case "${1:-}" in
  up)
    chmod 644 ../../database/schema.sql single.sql role.sql
    python3 -m pip download --only-binary=:all: --python-version 3.13 \
        --platform manylinux2014_x86_64 --implementation cp --abi cp313 \
        --require-hashes -r ../dual/requirements.txt -d wheels
    docker build -t lastvn-stage-pg:17 -f ../dual/Dockerfile.pg ../dual
    dc build de
    dc up -d --wait --pull never
    ;;
  de|ru) node=$1; shift; dc exec -T "$node" lastos --lab "$@" ;;
  test) dc exec -T de python -B test.py ;;
  bench) dc exec -T de python -B bench.py ;;
  paths) dc exec -T de python -B paths.py ;;
  *) dc "$@" ;;
esac
