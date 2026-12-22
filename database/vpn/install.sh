#!/bin/bash
set -euo pipefail
export LC_ALL=C
umask 077
files="lastos-limits.py qos/upload.py qos/usage_async.py database/migrate.py database/schema.sql database/live/de.py database/live/pg_accounts.py database/live/transfer.py database/live/accounts.sql database/vpn/deploy.py database/vpn/patch.py database/vpn/vpn_store.py database/vpn/guard.sql database/vpn/roles.sql"
base=https://raw.githubusercontent.com/viuwsiw/LastVN/611170b54cc1c9dec45bb4b7787f22ef7b8f4ca6
stage=$(mktemp -d)
cd "$stage"
mkdir -p qos database/live database/vpn
for f in $files; do
    curl -qfsSL --proto '=https' --retry 2 --max-time 40 "$base/$f" -o "$f"
done
sha256sum $files | sha256sum | grep -q '^9084ba8e45bb5b165ada18c423180c2289de15b61758c6a56934a174f0717417 '
echo VPN_FILES_OK
if [ "${1:-}" = download-only ]; then exit 0; fi
test "$(id -u)" = 0
test -f /etc/lastvn-central-de
dest=/opt/lastvn-vpn
if [ ! -e "$dest" ]; then
    install -d -m755 "$dest"
    install -d -m700 "$dest/release"
    cp -R lastos-limits.py database qos "$dest/release/"
fi
cd "$dest/release"
sha256sum $files | sha256sum | grep -q '^9084ba8e45bb5b165ada18c423180c2289de15b61758c6a56934a174f0717417 '
cat >"$dest/run" <<'RUN'
#!/bin/bash
exec /usr/bin/python3 -IB /opt/lastvn-vpn/release/database/vpn/deploy.py "$@"
RUN
chmod 700 "$dest/run"
"$dest/run" check
