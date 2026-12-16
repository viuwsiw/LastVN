"""Private on-host recovery check. Never initiate a reset or display addresses."""
from contextlib import closing
import getpass
import os
from pathlib import Path
import sqlite3
import sys
import time


def binding(db, login):
    if '@' in login:
        rows = db.execute('SELECT name, mail FROM users WHERE mail=? COLLATE NOCASE LIMIT 2',
                          (login,)).fetchall()
    else:
        rows = db.execute('SELECT name, mail FROM users WHERE name=?',(login,)).fetchall()
    if len(rows) != 1:
        return 'NO_UNIQUE_ACCOUNT'
    name,mail = rows[0]
    if not mail:
        return 'EMAIL_NOT_BOUND'
    active = db.execute("SELECT 1 FROM challenges WHERE purpose='reset' AND name=? AND mail=? "
                        "AND expires>? AND tries>0 LIMIT 1",(name,mail,int(time.time()))).fetchone()
    return 'EMAIL_BOUND ACTIVE_RESET' if active else 'EMAIL_BOUND'


if __name__ == '__main__':
    if os.geteuid() or not sys.stdin.isatty() or not Path('/etc/lastvn-central-de').is_file():
        sys.exit('DE root terminal required')
    target = getpass.getpass('LastVN login or email (hidden, Enter to skip): ').strip()
    if target:
        with closing(sqlite3.connect('file:/var/lib/lastvn-portal/accounts.db?mode=ro', uri=True)) as db:
            print(binding(db,target))
