#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")"
base=$(realpath ../../../database/shop)
export SHOP_SOCKET="${LAB_DIR:?}/socket"
mkdir -p "$SHOP_SOCKET"
chmod 700 "$LAB_DIR"
chmod 1777 "$SHOP_SOCKET" # confined within private parent, container postgres has a mapped UID
cp "$base/compose.yaml" "$LAB_DIR/"
install -m 644 "$base/pg_hba.conf" "$LAB_DIR/pg_hba.conf"
compose=(docker compose -p lastvnshoplab -f "$LAB_DIR/compose.yaml")
case "${1:-}" in
  up)
    "${compose[@]}" up -d --wait
    sql(){ "${compose[@]}" exec -T -u postgres db psql -X -v ON_ERROR_STOP=1 -U postgres "$@"; }
    if [[ ! -s "$LAB_DIR/shop.pg" ]]; then
      openssl rand -hex 32 >"$LAB_DIR/shop.pg"
      printf "CREATE ROLE shop_app LOGIN PASSWORD '%s';\nCREATE DATABASE lastvn_shop;\n" "$(cat "$LAB_DIR/shop.pg")" | sql postgres
      sql lastvn_shop < "$base/schema.sql"
      sql lastvn_shop < schema.sql
      sql lastvn_shop < member_orders.sql
    fi
    ;;
  stop|ps) "${compose[@]}" "$1";;
  check) "${compose[@]}" exec -T -u postgres db psql -X -U postgres lastvn_shop -c "SELECT version(); SELECT count(*) FILTER(WHERE email IS NOT NULL) shop_only,count(vpn_name) existing_users,count(telegram_id) linked FROM portal.shop_members; SELECT count(*) AS plans FROM portal.shop_plans;";;
  *) exit 2;;
esac
