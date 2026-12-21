#!/bin/bash
set -euo pipefail
export LC_ALL=C
umask 077
cd "/tmp/tmp.2PJkmor1UN"
mkdir -p database/shop portal/store
base=https://raw.githubusercontent.com/viuwsiw/LastVN/d17868cfaaba42ffa6b07becc8c986ae7f3832c0
files='database/shop/compose.yaml database/shop/cutover.py database/shop/driver.py database/shop/pg_hba.conf database/shop/schema.sql database/shop/transfer.py portal/store/__init__.py portal/store/pg.py portal/store/records.py'
for f in $files; do
    curl -q -fsSL --proto '=https' --retry 2 "$base/$f" -o "$f"
done
sha256sum $files | sha256sum | grep -q '^d32a7dd0b3052d70e263075a5c4820c9e6e7795d9d4f8797ef4c65af55a6ba31 '
echo FILES_OK
/usr/bin/python3 -IB database/shop/cutover.py apply
