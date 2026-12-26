#!/bin/bash
# Only create and remove a private, disposable Compose project.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
export SHOP_SOCKET="$work/socket"
mkdir "$SHOP_SOCKET"
chmod 777 "$SHOP_SOCKET"
cp database/shop/compose.yaml "$work/"
sed '/^local all all reject/i local lastvn_accounts vpn_reader,vpn_meter scram-sha-256' database/shop/pg_hba.conf > "$work/pg_hba.conf"
chmod 644 "$work/pg_hba.conf"
project="debench$(openssl rand -hex 8)"
dc() { docker compose -p "$project" -f "$work/compose.yaml" "$@"; }
cleanup() {
  dc down -v
  rm -f "$work/pg_hba.conf" "$work/compose.yaml"
  rmdir "$SHOP_SOCKET" "$work"
}
trap cleanup EXIT
dc up -d --wait --wait-timeout 120
id=$(dc ps -q db)
sql() { docker exec -i -u postgres "$id" psql -XqAt -v ON_ERROR_STOP=1 -d "$1"; }
export PGPASSWORD=$(openssl rand -hex 32)
sql postgres <<SQL
CREATE DATABASE lastvn_accounts;
CREATE DATABASE lastvn_shop;
CREATE ROLE vpn_control;
CREATE ROLE vpn_meter LOGIN PASSWORD '$PGPASSWORD';
CREATE ROLE vpn_reader LOGIN PASSWORD '$PGPASSWORD';
CREATE ROLE shop_app LOGIN PASSWORD '$PGPASSWORD';
SQL
sql lastvn_accounts <database/schema.sql
sql lastvn_accounts <database/vpn/roles.sql
sql lastvn_shop <database/shop/schema.sql
sql lastvn_shop <<'SQL'
INSERT INTO portal.shop_orders(id,created,sku,label,amount,account,email,consent,terms,ticket,uid)
SELECT i,i,'lab','lab',10,'lab','lab','lab','lab',i,i%500 FROM generate_series(1,5000) i;
ANALYZE;
SQL
sql lastvn_accounts <<'SQL'
INSERT INTO lastvn.identities SELECT 'lab'||i FROM generate_series(1,500) i;
INSERT INTO lastvn.limits SELECT name,0,0,NULL,false,false,'{}' FROM lastvn.identities;
INSERT INTO lastvn.subscriptions SELECT name,NULL,false FROM lastvn.identities;
ANALYZE;
SELECT version(),current_setting('shared_buffers'),current_setting('max_connections'),
       current_setting('fsync'),current_setting('synchronous_commit'),current_setting('data_checksums');
SQL
pid=$(docker inspect -f '{{.State.Pid}}' "$id")
export CGROUP="/sys/fs/cgroup$(cut -d: -f3 /proc/"$pid"/cgroup)"
test -r "$CGROUP/cpu.stat"
for cpu in 1.25 1.00 0.75; do
  docker update --cpus "$cpu" "$id" >/dev/null
  echo "LIMIT $cpu $(cat "$CGROUP/cpu.max") $(cat "$CGROUP/memory.max")"
  python -Bu lab/depg/bench.py "$cpu"
done
python -B lab/depg/test_cpu.py "$id"
sql lastvn_accounts <<'SQL'
SELECT 'CHECKPOINT_STATS',num_timed,num_requested FROM pg_stat_checkpointer;
SQL
echo DE_PG_LAB_OK
