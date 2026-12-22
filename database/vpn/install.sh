#!/bin/bash
set -euo pipefail
export LC_ALL=C
umask 077
files="lastos-limits.py qos/upload.py qos/usage_async.py database/migrate.py database/schema.sql database/live/de.py database/live/pg_accounts.py database/live/transfer.py database/live/accounts.sql database/vpn/deploy.py database/vpn/patch.py database/vpn/vpn_store.py database/vpn/guard.sql database/vpn/roles.sql"
base=https://raw.githubusercontent.com/viuwsiw/LastVN/15b24638f19ce322a5ac0b9c713143d64817aff0
stage=$(mktemp -d)
cd "$stage"
mkdir -p qos database/live database/vpn
for f in $files; do
    curl -qfsSL --proto '=https' --retry 2 --max-time 40 "$base/$f" -o "$f"
done
sha256sum $files | sha256sum | grep -q '^e8686d40a3e63a30cca8138d14bc3df4dc74fb18deec455a0f254a4907d3a064 '
echo VPN_FILES_OK
if [ "${1:-}" = download-only ]; then exit 0; fi
test "$(id -u)" = 0
test -f /etc/lastvn-central-de
dest=/opt/lastvn-vpn
install -d -m755 "$dest"
release="$dest/release-15b2463"
if [ ! -e "$release" ]; then
    tmp=$(mktemp -d "$dest/.new.XXXXXXXX")
    cp -R lastos-limits.py database qos "$tmp/"
    mv -T "$tmp" "$release"
fi
cd "$release"
sha256sum $files | sha256sum | grep -q '^e8686d40a3e63a30cca8138d14bc3df4dc74fb18deec455a0f254a4907d3a064 '
/usr/bin/python3 -IB database/vpn/deploy.py check
wrapper=$(mktemp "$dest/.run.XXXXXXXX")
cat >"$wrapper" <<'RUN'
#!/bin/bash
exec /usr/bin/python3 -IB /opt/lastvn-vpn/release-15b2463/database/vpn/deploy.py "$@"
RUN
chmod 700 "$wrapper"
mv -T "$wrapper" "$dest/run"
echo DE_CHECK_READY
