"""One persistent marker per failed service. No logs or credentials in alerts."""

import os
import sys
from pathlib import Path

ROOT = Path("/var/lib/lastvn-alert")
UNITS = {
    "lastvn-auth.service": "авторизация",
    "lastvn-gateway@admin.service": "административный API",
    "lastvn-gateway@client.service": "клиентский API",
    "lastvn-poll.service": "Telegram-бот",
    "lastvn-backup.service": "копирование базы DE",
    "lastvn-config-backup.service": "копирование конфигураций DE",
}


def mark(unit, root=ROOT):
    if unit not in UNITS:
        raise ValueError("Unknown unit")
    try:
        fd = os.open(root / unit, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        return
    os.close(fd)


def drain(auth, root=ROOT):
    if not root.is_dir():
        return
    for unit, label in UNITS.items():
        path = root / unit
        if not path.is_file():
            continue
        stamp = path.stat().st_mtime_ns
        with auth.db:
            auth.db.execute("BEGIN IMMEDIATE")
            last = auth.row("SELECT stamp,queued FROM watchdog WHERE unit=?", unit)
            now = auth.now()
            if not last or (last[0] != stamp and now - last[1] >= 900):
                for row in auth.db.execute("SELECT id FROM users WHERE role='ADMIN'"):
                    auth.notify(
                        row[0],
                        "LastVN · сбой службы «"
                        + label
                        + "». Проверьте состояние на DE.",
                    )
                auth.db.execute(
                    "INSERT OR REPLACE INTO watchdog VALUES(?,?,?)", (unit, stamp, now)
                )
        path.unlink(missing_ok=True)


if __name__ == "__main__":
    mark(sys.argv[1])
