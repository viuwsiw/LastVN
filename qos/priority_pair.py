"""Upgrade an existing demand-based LastVN HQ policy on DE."""
import fcntl
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess as sp
import tempfile
import time

HQ = Path('/opt/lastvn-hq/hq.py')
READY = Path('/run/lastvn-hq/ready')
SERVICE = 'lastvn-hq.service'
NAMES = ('mama_test', 'notebook_anton')
OLD_PLAN = """    cfg.pop('_preferred_port',None)
    owner = limits.get('mama_test', {})
    if not owner.get('blocked') and owner.get('port') in ports:
        cfg['_preferred_port'] = owner['port']"""
NEW_PLAN = """    cfg.pop('_preferred_port', None)
    cfg['_preferred_ports'] = tuple(
        limits[name]['port'] for name in ('mama_test', 'notebook_anton')
        if name in limits and not limits[name].get('blocked') and limits[name].get('port') in ports
    )"""
OLD_WEIGHT = """    port = cfg.get('_preferred_port')
    preferred = port is not None and minor in (leaf(port,0),leaf(port,1))"""
NEW_WEIGHT = """    preferred = any(minor in (leaf(p, 0), leaf(p, 1)) for p in cfg.get('_preferred_ports', ()))"""


def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def patch(source):
    require('# Demand scheduling by HTB' in source and '131072 if preferred else 65536' in source,
            'EXPECTED_DEMAND_HQ')
    if NEW_PLAN in source and NEW_WEIGHT in source:
        return source
    for old, new in ((OLD_PLAN, NEW_PLAN), (OLD_WEIGHT, NEW_WEIGHT)):
        require(source.count(old)==1, 'CUSTOM_HQ_PRESERVED')
        source=source.replace(old,new)
    compile(source,str(HQ),'exec')
    return source


def write(body):
    with tempfile.TemporaryDirectory(dir=HQ.parent) as tmp:
        path=Path(tmp)/'hq.py'
        path.write_bytes(body)
        path.chmod(HQ.stat().st_mode & 0o777)
        path.replace(HQ)


def active(unit):
    return sp.run(['systemctl','is-active','--quiet',unit],timeout=8).returncode==0


def verify():
    h=runpy.run_path(str(HQ))
    (cfg,ports),_=h['plan']()
    require(h['owned']() and READY.exists() and active(SERVICE),'HQ_NOT_READY')
    limits=json.loads(h['LIMITS'].read_bytes())
    # Check actual class quanta on both directions, including non-priority accounts.
    rows=h['tc']('-d class show dev lo')
    quanta={int(m,16):int(q) for m,q in re.findall(
        r'class htb ab00:([0-9a-f]+)\s+[^\n]*?\bquantum\s+(\d+)',rows)}
    preferred=set(cfg['_preferred_ports'])
    for p in ports:
        for d in (0,1):
            require(quanta.get(h['leaf'](p,d))==(131072 if p in preferred else 65536),
                    'HQ_QUANTUM_MISMATCH')
    for name in NAMES:
        entry=limits.get(name,{})
        if entry.get('port') in preferred and not entry.get('blocked'):
            print(name,'2x UP/DOWN','cap_Mbps',entry.get('mbps') or 'uncapped')
        else:
            print(name,'MISSING_OR_DISABLED')
    print('HQ_PAIR_VERIFIED',len(preferred))


def apply():
    require(os.geteuid()==0 and Path('/etc/lastvn-central-de').is_file(),'DE_ROOT_REQUIRED')
    require(HQ.is_file() and not HQ.is_symlink() and HQ.stat().st_uid==0,'CHECK_HQ')
    require(active(SERVICE) and READY.is_file() and not active('lastvn-mama-trial.service'),'CHECK_HQ_OR_TRIAL')
    source=HQ.read_text()
    update=patch(source)
    if update==source:
        verify()
        return
    backup=Path(tempfile.mkdtemp(dir='/root',prefix='lastvn-pair-'))/'hq.py'
    shutil.copy2(HQ,backup)
    print('BACKUP',backup,flush=True)
    restart=False
    try:
        write(update.encode())
        sp.run(['/usr/bin/python3','-B',str(HQ),'check'],check=True,timeout=20)
        restart=True
        stamp=time.time_ns()
        sp.run(['systemctl','restart',SERVICE],check=True,timeout=45)
        for _ in range(80):
            if READY.exists() and READY.stat().st_mtime_ns>=stamp:
                verify()
                return
            time.sleep(.5)
        raise RuntimeError('HQ_TIMEOUT')
    except BaseException:
        write(backup.read_bytes())
        if restart:
            sp.run(['systemctl','restart',SERVICE],check=True,timeout=45)
        print('PREVIOUS_HQ_RESTORED')
        raise


if __name__=='__main__':
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        apply()
