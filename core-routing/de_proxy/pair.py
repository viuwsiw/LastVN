"""Run from a private root directory containing proxy.py and handshake.py."""
import fcntl
import os
from pathlib import Path
import runpy
import sys
import time

base=Path(__file__).resolve().parent
p=runpy.run_path(str(base/'proxy.py'))


def run(op):
    if (sys.flags.optimize or os.geteuid() or op not in ('apply','rollback','check')
            or not Path('/etc/lastvn-central-de').is_file() or base.stat().st_uid or base.stat().st_mode&0o077):
        sys.exit('Use root and a private staging directory on DE')
    txn=[]
    for profile,(name,port) in p['SITES'].items():
        path=Path('/etc/nginx/conf.d')/name
        old=path.read_bytes()
        save=base/(profile+'.before')
        if op=='rollback':
            new=save.read_bytes()
            if old!=p['tune'](new,port,64):
                sys.exit('later changes preserved')
        else:
            if save.exists():
                sys.exit('backup exists')
            new=p['tune'](old,port,64)
        txn.append((path,old,new,save))
    if op!='rollback':
        p['health']()
    if op=='check':
        print('PAIR_READY')
        return
    if op=='apply':
        for path,old,new,save in txn:
            with save.open('xb') as f:
                f.write(old)
                f.flush()
                os.fsync(f.fileno())
    done=[]
    try:
        for path,old,new,save in txn:
            p['replace'](path,old,new)
            done.append((path,old,new))
        p['reload']()
        time.sleep(3)
        p['health']()
    except BaseException:
        for path,old,new in reversed(done):
            p['replace'](path,new,old)
        p['reload']()
        raise
    print('PAIR_OK',op)


if __name__=='__main__':
    os.umask(0o077)
    with open('/run/lock/lastos-admin.lock','a') as lock, open('/run/lastvn-direct-ws.lock','a') as other:
        for f in (lock,other):
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        run(sys.argv[1])