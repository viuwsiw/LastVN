"""Enable parallel family selection only on the DE direct egress."""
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
BACK = Path('/root/lastvn-dualstack')
RACE = dict(prioritizeIPv6=True, interleave=1, tryDelayMs=200, maxConcurrentTry=2)
UNITS = {GW:'lastos-limits', MAIN:'xray'}


def configure(cfg):
    direct, = [o for o in cfg['outbounds'] if o.get('tag')=='direct']
    if direct['protocol']!='freedom' or direct.get('sendThrough') or direct.get('proxySettings'):
        raise ValueError('Unexpected DE direct egress')
    settings = direct.setdefault('settings',{})
    sock = direct.setdefault('streamSettings',{}).setdefault('sockopt',{})
    if sock.get('dialerProxy') or sock.get('interface'):
        raise ValueError('Bound direct route')
    if cfg.get('dns',{}).get('queryStrategy','UseIP').lower()!='useip':
        raise ValueError('Custom DNS family policy')
    if any('0.0.0.0/0' in r.get('ip',[]) or '::/0' in r.get('ip',[]) for r in settings.get('finalRules',[])):
        raise ValueError('An address family is blocked by policy')
    for section,key in ((direct,'targetStrategy'),(settings,'targetStrategy'),
                        (settings,'domainStrategy'),(sock,'domainStrategy')):
        if section.get(key,'').lower() not in ('','asis','forceipv6v4','forceip','useip','useipv6v4'):
            raise ValueError('Unexpected address policy')
    for section,key in ((direct,'targetStrategy'),(settings,'targetStrategy'),(settings,'domainStrategy')):
        section.pop(key,None)
    dns = cfg.get('dns',{})
    if dns.get('servers')==['2606:4700:4700::1111','2001:4860:4860::8888']:
        dns['servers']=['2606:4700:4700::1111','1.1.1.1','2001:4860:4860::8888','8.8.8.8']
    sock.update(domainStrategy='ForceIP',happyEyeballs=RACE.copy())
    return cfg


def atomic(path,body):
    st=path.stat()
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        f.write(body)
        os.fchown(f.fileno(),st.st_uid,st.st_gid)
        os.fchmod(f.fileno(),stat.S_IMODE(st.st_mode)&0o640)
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
        sp.run(['systemctl','restart',UNITS[p]],check=True)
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
    for path in UNITS:
        if path.is_symlink() or path.stat().st_uid or not ready(path):
            raise SystemExit('Check service '+UNITS[path])
        body=path.read_bytes()
        cfg=json.loads(body)
        if mode=='rollback':
            if body!=(BACK/(path.name+'.applied')).read_bytes():
                raise SystemExit('Configuration changed since update. Refusing stale rollback.')
            candidate=(BACK/path.name).read_bytes()
        else:
            before=json.loads(body)
            configure(cfg)
            candidate=json.dumps(cfg,ensure_ascii=False,indent=2).encode() if cfg!=before else body
        old[path]=body
        new[path]=candidate
        with tempfile.NamedTemporaryFile(suffix='.json') as f:
            f.write(candidate)
            f.flush()
            sp.run([XRAY,'run','-test','-c',f.name],stdout=sp.DEVNULL,check=True)
    changed=[p for p in old if old[p]!=new[p]]
    if not changed:
        print('DE_DUAL_ALREADY_SET')
        return
    if mode=='apply':
        if BACK.exists():
            raise SystemExit('Existing backup. Check previous update before proceeding.')
        from test_dualstack import test
        test(XRAY,1)
        for family,url in [('4','https://api4.ipify.org'),('6','https://api6.ipify.org')]:
            sp.run(['curl','-'+family,'--noproxy','*','--connect-timeout','4','--max-time','8','-fsS','-o','/dev/null',url],check=True)
        BACK.mkdir(mode=0o700,exist_ok=False)
        for p in old:
            (BACK/p.name).write_bytes(old[p])
            (BACK/(p.name+'.applied')).write_bytes(new[p])
        shutil.copyfile(__file__,BACK/'de_dual.py')
    try:
        for p in changed:
            atomic(p,new[p])
        restart(changed)
    except BaseException:
        for p in changed:
            atomic(p,old[p])
        restart(changed)
        if mode=='apply':
            BACK.rename(str(BACK)+'.failed.'+str(time.time_ns()))
        print('DE_DUAL_RESTORED')
        raise
    if mode=='rollback':
        BACK.rename(str(BACK)+'.restored.'+str(time.time_ns()))
    print('DE_DUAL_'+mode.upper()+'_OK',flush=True)


if __name__=='__main__':
    if os.geteuid() or not Path('/etc/lastvn-central-de').exists() or sys.argv[1:] not in (['apply'],['rollback']):
        sys.exit('DE root only: apply | rollback')
    os.umask(0o077)
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        install(sys.argv[1])
