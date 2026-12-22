"""Weighted HTB borrowing for the selected LastOS account on DE."""
from pathlib import Path
import tempfile
import fcntl
import os
import shutil
import subprocess as sp
import time

HQ = Path('/opt/lastvn-hq/hq.py')
READY = Path('/run/lastvn-hq/ready')
SERVICE = 'lastvn-hq.service'


def patch(text):
    if 'def account_htb(' in text:
        raise ValueError('ALREADY_PATCHED_OR_CUSTOM')
    def edit(old,new):
        nonlocal text
        if text.count(old)!=1:
            raise ValueError('UNKNOWN_HQ '+old[:60])
        text = text.replace(old,new)
    edit('def htb(parent, minor, rate, ceil, op):','''def account_htb(cfg, parent, minor, rate, ceil, op):
    # Same HTB priority band, twice the DRR quantum for spare capacity.
    # Lift only the adaptive part of a ceiling, never the guaranteed rate or PIR.
    port = cfg.get('_preferred_port')
    preferred = port is not None and minor in (leaf(port,0),leaf(port,1))
    if preferred:
        ceil = min(cfg['pir'], rate + 2 * (ceil - rate))
    htb(parent, minor, rate, ceil, op, 131072 if preferred else 65536)


def htb(parent, minor, rate, ceil, op, quantum=65536):''')
    edit('cburst {cburst} quantum 65536','cburst {cburst} quantum {quantum}')
    edit("htb(str(2+d), m, cfg['cir']", "account_htb(cfg, str(2+d), m, cfg['cir']")
    edit("htb(str(2+d),m,old[0]['cir']", "account_htb(old[0],str(2+d),m,old[0]['cir']")
    edit('balance(*old, prev, current, leaf, htb, ceilings)',
         'balance(*old, prev, current, leaf, lambda *args: account_htb(old[0], *args), ceilings)')
    edit('    plan.reported = tuple(excluded)',"""    plan.reported = tuple(excluded)
    cfg.pop('_preferred_port',None)
    owner = limits.get('mama_test', {})
    if not owner.get('blocked') and owner.get('port') in ports:
        cfg['_preferred_port'] = owner['port']""")
    return text


def write(data):
    with tempfile.NamedTemporaryFile(dir=HQ.parent,delete=False) as f:
        f.write(data)
        os.fchmod(f.fileno(),HQ.stat().st_mode & 0o777)
    Path(f.name).replace(HQ)


def apply():
    if HQ.is_symlink() or HQ.stat().st_uid or not READY.is_file():
        raise ValueError('CHECK_HQ')
    changed = patch(HQ.read_text())
    compile(changed,str(HQ),'exec')
    backup = Path(tempfile.mkdtemp(dir='/root',prefix='lastvn-priority-'))/'hq.py'
    shutil.copy2(HQ,backup)
    print('BACKUP',backup,flush=True)
    restarted = False
    try:
        write(changed.encode())
        sp.run(['/usr/bin/python3','-B',str(HQ),'check'],check=True)
        restarted = True
        stamp = time.time_ns()
        sp.run(['systemctl','restart',SERVICE],check=True)
        for _ in range(60):
            if READY.exists() and READY.stat().st_mtime_ns>=stamp:
                sp.run(['systemctl','is-active','--quiet',SERVICE],check=True)
                print('HQ_PRIORITY_INSTALLED mama_test')
                return
            time.sleep(.5)
        raise RuntimeError('HQ_NOT_READY')
    except BaseException:
        write(backup.read_bytes())
        if restarted:
            sp.run(['systemctl','restart',SERVICE],check=True)
        raise


if __name__=='__main__':
    if os.geteuid() or not Path('/etc/lastvn-central-de').is_file():
        raise SystemExit('DE_ROOT_REQUIRED')
    with open('/run/lock/lastos-admin.lock','a') as f:
        fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        apply()
