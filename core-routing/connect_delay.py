"""Adjust only the DE direct TCP address race delay."""
import fcntl
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess as sp
import sys
import tempfile
import time

MAIN = Path('/usr/local/etc/xray/config.json')
GW = Path('/etc/lastos-limits-egress.json')
XRAY = '/usr/local/bin/xray'
BACK = Path('/root/lastvn-connect-100')
UNITS = {GW:'lastos-limits', MAIN:'xray'}


def configure(cfg,mode,label):
    matches=[o for o in cfg.get('outbounds',[]) if o.get('tag')=='direct']
    if len(matches)!=1 or matches[0].get('protocol')!='freedom':
        print(label,'SKIP_DIRECT')
        return False
    direct=matches[0]
    sock=direct.get('streamSettings',{}).get('sockopt',{})
    race=sock.get('happyEyeballs')
    strategy=str(sock.get('domainStrategy','')).lower()
    if not isinstance(race,dict):
        print(label,'SKIP_NO_HAPPY_EYEBALLS')
        return False
    delay=race.get('tryDelayMs')
    print(label,'delay_ms',delay if type(delay) is int else 'unset',
          'ipv6_first',race.get('prioritizeIPv6') is True)
    if strategy not in ('forceip','useip') or sock.get('dialerProxy') or direct.get('proxySettings'):
        print(label,'SKIP_OTHER_ROUTE')
        return False
    if type(delay) is not int or delay!=(200 if mode=='apply' else 100):
        print(label,'KEEP_DELAY')
        return False
    race['tryDelayMs']=100 if mode=='apply' else 200
    return True


def atomic(path,body):
    st=path.stat()
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        f.write(body)
        os.fchown(f.fileno(),st.st_uid,st.st_gid)
        os.fchmod(f.fileno(),stat.S_IMODE(st.st_mode))
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name,path)


def ready(path):
    if sp.run(['systemctl','is-active','--quiet',UNITS[path]]).returncode:
        return False
    if path==GW and not Path('/run/lastos-limits/control.sock').is_socket():
        return False
    port='16099' if path==GW else ('29443' if Path('/etc/systemd/system/xray.service.d/zzz-lastvn-front.conf').exists() else '443')
    return bool(sp.check_output(['ss','-Hlt','sport = :'+port]).strip())


def restart(paths):
    for p in paths:
        sp.run(['systemctl','restart',UNITS[p]],check=True,timeout=90)
        for _ in range(30):
            time.sleep(.5)
            if ready(p):
                time.sleep(1)
                if ready(p):
                    break
        else:
            raise RuntimeError(UNITS[p]+' unavailable')


def install(mode):
    old={}
    new={}
    paths=list(UNITS)
    if mode=='rollback':
        paths=[p for p in paths if (BACK/p.name).is_file() and (BACK/(p.name+'.applied')).is_file()]
        if not paths:
            raise SystemExit('NO_BACKUP')
    for path in paths:
        if path.is_symlink() or path.stat().st_uid or not ready(path):
            raise SystemExit('Check service '+UNITS[path])
        body=path.read_bytes()
        cfg=json.loads(body)
        if not configure(cfg,mode,UNITS[path]):
            if mode=='rollback':
                raise SystemExit('LATER_POLICY_PRESERVED')
            continue
        candidate=json.dumps(cfg,ensure_ascii=False,indent=2).encode()
        if mode=='rollback':
            original=(BACK/path.name).read_bytes()
            if json.loads(original)==cfg:
                candidate=original
        old[path]=body
        new[path]=candidate
        with tempfile.NamedTemporaryFile(suffix='.json') as f:
            f.write(candidate)
            f.flush()
            sp.run([XRAY,'run','-test','-c',f.name],stdout=sp.DEVNULL,check=True,timeout=30)
    changed=[p for p in old if old[p]!=new[p]]
    if not changed:
        print('NO_CHANGE_NO_RESTART')
        return
    if mode=='apply':
        if BACK.exists():
            raise SystemExit('Existing backup. Check previous update before proceeding.')
        BACK.mkdir(mode=0o700,exist_ok=False)
        for p in old:
            (BACK/p.name).write_bytes(old[p])
            (BACK/(p.name+'.applied')).write_bytes(new[p])
        shutil.copyfile(__file__,BACK/'connect.py')
    written=[]
    try:
        for p in changed:
            if p.read_bytes()!=old[p]:
                raise RuntimeError('CONCURRENT_EDIT')
            atomic(p,new[p])
            written.append(p)
        restart(changed)
    except BaseException:
        for p in written:
            if p.read_bytes()==new[p]:
                atomic(p,old[p])
        restart(written)
        if mode=='apply':
            BACK.rename(str(BACK)+'.failed.'+str(time.time_ns()))
        print('DE_CONNECT_RESTORED')
        raise
    if mode=='rollback':
        BACK.rename(str(BACK)+'.restored.'+str(time.time_ns()))
    print('DE_CONNECT_'+mode.upper()+'_OK',flush=True)


if __name__=='__main__':
    if os.geteuid() or not Path('/etc/lastvn-central-de').exists() or sys.argv[1:] not in (['apply'],['rollback']):
        sys.exit('DE root only: apply | rollback')
    os.umask(0o077)
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        install(sys.argv[1])
