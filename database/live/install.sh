#!/bin/bash
set -euo pipefail
export LC_ALL=C
umask 077
files="database/live/de.py database/live/accounts.sql database/live/pg_accounts.py database/live/transfer.py database/schema.sql database/migrate.py mail/ops.py portal/mail_layout.py qos/upload.py qos/usage_async.py"
base=https://raw.githubusercontent.com/viuwsiw/LastVN/2eb7d90582b2d8e9fb44502461b03c466e1043c0
stage=$(mktemp -d)
cd "$stage"
mkdir -p database/live mail portal qos
for f in $files; do
    curl -qfsSL --proto '=https' --retry 2 --max-time 40 "$base/$f" -o "$f"
done
sha256sum $files | sha256sum | grep -q '^d8a36cce2de4303932602685523d22f6d6f45a366c221dcd65bced70ee3eaa03 '
echo FILES_OK
if [ "${1:-}" = download-only ]; then exit 0; fi
test "$(id -u)" = 0
test -f /opt/lastvn-shop-pg/enabled
dest=/opt/lastvn-release-de
if [ ! -e "$dest" ]; then
    install -d -m 700 "$dest"
    cp -R database mail portal qos "$dest/"
fi
cd "$dest"
sha256sum $files | sha256sum | grep -q '^d8a36cce2de4303932602685523d22f6d6f45a366c221dcd65bced70ee3eaa03 '
/usr/bin/python3 -IB database/live/de.py stage
/usr/bin/python3 -IB mail/ops.py install
/usr/bin/python3 -IB qos/usage_async.py check
echo DE_STAGE_OK
