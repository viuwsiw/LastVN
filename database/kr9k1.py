"""One-account LastOS live update. No database or HTB edits."""
import fcntl
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys

NAME = 'kr9k1'
METER = Path('/usr/local/sbin/lastos-limits')
LIMITS = Path('/etc/lastos-limits.json')


def change(api, action):
    before=json.loads(LIMITS.read_bytes())
    owner=before[NAME]
    if (owner.get('blocked') or owner.get('port')!=16111 or
            any(row.get('reset_usage') for row in before.values())):
        raise SystemExit('ACCOUNT_CHANGED_OR_RESET_PENDING')
    old,new=(1500,0) if action=='apply' else (0,1500)
    if owner.get('mbps')==new:
        print('ALREADY_SET',NAME,new)
        return
    if owner.get('mbps')!=old or api['SETTINGS']!=LIMITS or api['world']()!=before:
        raise SystemExit('POLICY_CHANGED')
    target={**before,NAME:dict(owner,mbps=new)}
    api['save_live'](target)
    if json.loads(LIMITS.read_bytes())!=target:
        raise SystemExit('CONCURRENT_CHANGE_CHECK_LIMITS')
    print('KR9K1_OK',old,'->',new,'quota unchanged')


if __name__=='__main__':
    if sys.argv[1:] not in (['apply'],['rollback']) or os.geteuid() or not Path('/etc/lastvn-central-de').is_file():
        sys.exit('DE_ROOT_APPLY_OR_ROLLBACK')
    if METER.is_symlink() or METER.stat().st_uid or METER.stat().st_mode & 0o022:
        sys.exit('UNKNOWN_METER')
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        for unit in ('lastos-limits','lastvn-hq'):
            subprocess.run(['systemctl','is-active','--quiet',unit],check=True)
        change(runpy.run_path(str(METER)),sys.argv[1])
