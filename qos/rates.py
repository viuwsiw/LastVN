"""Live DE rate change with per-class checks and reversible file updates."""
import fcntl
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
import hq

HOME = Path('/opt/lastvn-portal/index.html')
BACK = Path('/root/lastvn-rate-1500')
METER = Path('/usr/local/sbin/lastos-limits')


def write(path, data):
    st = path.stat()
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        f.write(data)
        os.fchown(f.fileno(),st.st_uid,st.st_gid)
        os.fchmod(f.fileno(),st.st_mode & 0o777)
    os.replace(f.name,path)


def classes_ok(rows, ports, rate):
    classes={r['handle']:r.get('options',r) for r in rows if r.get('class',r.get('kind'))=='htb'}
    for p in ports:
        for d in (0,1):
            values=classes.get(f'ab00:{hq.leaf(p,d):x}',{})
            if values.get('rate')!=rate*125000 or values.get('ceil',0)<rate*125000:
                return False
    return bool(ports)


def verify(cfg,ports):
    end=time.monotonic()+cfg['interval']*2+10
    while time.monotonic()<end:
        if hq.owned() and classes_ok(json.loads(hq.tc('-j class show dev lo')),ports,cfg['cir']):
            subprocess.run(['systemctl','is-active','--quiet','lastvn-hq.service'],check=True)
            return
        time.sleep(1)
    raise RuntimeError('HTB_RATE_NOT_CONFIRMED')


def apply(undo):
    (old,ports),_=hq.plan()
    if not ports or not hq.owned():
        sys.exit('HQ_NOT_READY')
    limits=json.loads(hq.LIMITS.read_bytes())
    original={hq.POLICY:hq.POLICY.read_bytes()}
    if undo:
        meta=json.loads((BACK/'changes.json').read_bytes())
        if old!=meta['new']:
            sys.exit('POLICY_CHANGED')
        new=meta['old']
        names=meta['caps']
        if any(limits.get(k,{}).get('mbps')!=1500 or limits[k]['port']!=v for k,v in names.items()):
            sys.exit('LIMITS_CHANGED')
    else:
        if BACK.exists():
            meta=json.loads((BACK/'changes.json').read_bytes())
            if old!=meta['new']:
                sys.exit('CHECK_PREVIOUS_BACKUP')
            verify(old,ports)
            print('ALREADY_APPLIED',len(ports),'accounts')
            return
        if old['cir'] not in (1000,1500):
            sys.exit('CUSTOM_CIR')
        new=dict(old,cir=1500)
        names={k:v['port'] for k,v in limits.items() if not v.get('blocked') and v.get('mbps')==1000}
    hq.validate(new,ports)
    verify(old,ports)
    save=None
    if names:
        save=runpy.run_path(str(METER))['save_live']
    desired={hq.POLICY:(json.dumps(new)+'\n').encode()}
    if HOME.is_file():
        html=HOME.read_text()
        if undo:
            if (BACK/'home.after').exists() and html==(BACK/'home.after').read_text():
                desired[HOME]=(BACK/'home.before').read_bytes()
        else:
            updated=html.replace('1 Гбит/с','1,5 Гбит/с').replace('1,5 Гбит/с — целевой максимум','1,5 Гбит/с — ориентир на подписку в каждом направлении')
            if html!=updated:
                desired[HOME]=updated.encode()
        if HOME in desired:
            original[HOME]=html.encode()
    if not undo:
        BACK.mkdir(mode=0o700)
        (BACK/'changes.json').write_text(json.dumps(dict(old=old,new=new,caps=names)))
        if HOME in desired:
            (BACK/'home.before').write_bytes(original[HOME])
            (BACK/'home.after').write_bytes(desired[HOME])
    changed=[]
    try:
        if hq.POLICY.read_bytes()!=original[hq.POLICY]:
            raise RuntimeError('POLICY_CHANGED')
        for path,data in desired.items():
            write(path,data)
            changed.append(path)
            if path==hq.POLICY:
                verify(new,ports)
        if names:
            if json.loads(hq.LIMITS.read_bytes())!=limits:
                raise RuntimeError('LIMITS_CHANGED')
            for k in names:
                limits[k]['mbps']=1000 if undo else 1500
            save(limits)
    except BaseException:
        for path in reversed(changed):
            write(path,original[path])
        verify(old,ports)
        if not undo:
            BACK.rename(BACK.with_name(BACK.name+'.failed.'+str(time.time_ns())))
        print('PREVIOUS_RATES_RESTORED')
        raise
    if undo:
        BACK.rename(BACK.with_name(BACK.name+'.restored.'+str(time.time_ns())))
    lower=sum(0<v.get('mbps',0)<new['cir'] for v in limits.values() if not v.get('blocked'))
    print('DE_RATE_OK','accounts',len(ports),'upload/download',new['cir'],'Mbit/s each',
          'pool',new['pool'],'legacy caps changed',len(names),'lower custom caps',lower)


if __name__=='__main__':
    if os.geteuid() or not Path('/etc/lastvn-central-de').exists() or sys.argv[1:] not in ([],['rollback']):
        sys.exit('Run on DE as root')
    with open('/run/lock/lastos-admin.lock','a') as lock, open('/run/lastvn-hq-install.lock','a') as other:
        for f in (lock,other):
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        apply(bool(sys.argv[1:]))
