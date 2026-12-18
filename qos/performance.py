"""Transactional update of the existing DE meter and active LastVN HQ."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
HQ = Path('/opt/lastvn-hq')
METER = Path('/usr/local/sbin/lastos-limits')
METRICS = HQ/'metrics.py'
PROFILE = HQ/'net_profile.py'
UNIT = Path('/etc/systemd/system/lastvn-perf.service')
BACK = Path('/root/lastvn-perf-v1')
NETWORK = b"""[Unit]
Description=LastVN DE TCP autotuning and RX steering
Wants=network-online.target
After=network-online.target systemd-sysctl.service

[Service]
Type=oneshot
RemainAfterExit=yes
UMask=0077
ExecStart=/usr/bin/python3 -IB /opt/lastvn-hq/net_profile.py start
ExecStop=/usr/bin/python3 -IB /opt/lastvn-hq/net_profile.py stop

[Install]
WantedBy=multi-user.target
"""


def digest(data):
    return hashlib.sha256(data).hexdigest()


def meter(source):
    # Preserve the installed accounting, half-close and quota implementations.
    start = source.find('    async def upload(self, reader, writer')
    if start < 0 or 'pending_yield = 0' in source:
        return source
    for size in (65536,131072):
        for progress in ('','            progress[0] += len(chunk)\n'):
            loop = (f'        while chunk := await reader.read({size}):\n'
                    '            writer.write(chunk)\n            self.uploaded += len(chunk)\n'
                    +progress+'            await writer.drain()\n        writer.write_eof()')
            if source.count(loop)==1 and source.partition(loop)[0].splitlines()[-1].startswith('    async def upload('):
                body = '        pending_yield = 0\n'+loop.replace('        writer.write_eof()', '''            pending_yield += len(chunk)
            if pending_yield >= 262144:
                pending_yield = 0
                await asyncio.sleep(0)
        writer.write_eof()''')
                result = source.replace(loop,body)
                compile(result,'meter','exec')
                return result
    return source


def system(*args):
    sp.run(['systemctl',*args],check=True,timeout=60)


def put(path,data):
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        f=Path(tmp)/'new'
        f.write_bytes(data)
        if path.exists():
            st = path.stat()
            os.chown(f,st.st_uid,st.st_gid)
            f.chmod(st.st_mode & 0o777)
        else:
            f.chmod(0o644)
        os.replace(f,path)


def restart(files):
    for path,service,ready in [(METER,'lastos-limits','/run/lastos-limits/control.sock'),
                               (METRICS,'lastvn-hq','/run/lastvn-hq/ready')]:
        if path in files:
            system('restart',service)
            for _ in range(60):
                if Path(ready).exists():
                    break
                time.sleep(.5)
            else:
                raise RuntimeError(service+' failed to initialise')
            system('is-active','--quiet',service)


def rollback():
    meta=json.loads((BACK/'files.json').read_text())
    changed=[]
    for name,pair in meta.items():
        path=Path(name)
        if path not in (UNIT,METER,METRICS,PROFILE) or path.is_symlink():
            raise ValueError('Unsafe target')
        now=digest(path.read_bytes()) if path.exists() else None
        if now not in pair:
            raise ValueError('Later change: '+name)
        if pair[0] and digest((BACK/path.name).read_bytes())!=pair[0]:
            raise ValueError('Invalid backup')
        if now==pair[1]:
            changed.append(path)
    if UNIT in changed:
        system('disable','--now',UNIT.name)
    for path in changed:
        if meta[str(path)][0] is None:
            path.unlink()
        else:
            put(path,(BACK/path.name).read_bytes())
    system('daemon-reload')
    restart(changed)
    BACK.rename(BACK.with_name(BACK.name+'.restored.'+str(time.time_ns())))
    print('PERF_ROLLBACK_OK')


def install():
    if BACK.exists() or any(p.exists() or p.is_symlink() for p in (UNIT,PROFILE)):
        raise ValueError('Existing installation or backup')
    system('is-active','--quiet','lastos-limits')
    system('is-active','--quiet','lastvn-hq')
    for p in (METER,METRICS):
        if p.is_symlink() or p.stat().st_uid != os.geteuid() or p.stat().st_mode & 0o022:
            raise ValueError('Unexpected file ownership')
    old = {p:p.read_bytes() for p in (METER,METRICS)}
    if digest(old[METRICS]) not in (digest((HERE/'metrics.py').read_bytes()),
        'aa7d9362932b8c889ba526788dc9796aae91548142cfe087ee668a9f90c60721',
        '00109728270a902cb0e28eb041088f7858b4e6d9b16ed2ebac601046c6bf5e52'):
        raise ValueError('Custom HQ metrics. No changes.')
    metrics=(HERE/'metrics.py').read_bytes()
    if not (HQ/'governor.py').is_file():
        metrics=metrics.replace(b'from governor import connections',b'def connections(): return None')
    files={PROFILE:(HERE/'net_profile.py').read_bytes(),UNIT:NETWORK}
    if metrics!=old[METRICS]:
        files[METRICS]=metrics
    new=meter(old[METER].decode()).encode()
    if new!=old[METER]:
        files[METER]=new
    else:
        print('METER_UNCHANGED')
    for path,data in files.items():
        if path!=UNIT:
            compile(data,str(path),'exec')
    with tempfile.TemporaryDirectory(dir=BACK.parent) as tmp:
        folder=Path(tmp)/'backup'
        folder.mkdir(mode=0o700)
        meta={}
        for path,data in files.items():
            if path in old:
                (folder/path.name).write_bytes(old[path])
            meta[str(path)]=[digest(old[path]) if path in old else None,digest(data)]
        (folder/'files.json').write_text(json.dumps(meta))
        (folder/'performance.py').write_bytes(Path(__file__).read_bytes())
        folder.rename(BACK)
    try:
        for path,data in files.items():
            if (path.read_bytes() if path.exists() else None)!=old.get(path):
                raise ValueError('Concurrent update')
            put(path,data)
        system('daemon-reload')
        system('enable','--now',UNIT.name)
        restart(files)
    except BaseException:
        rollback()
        raise
    print('PERF_DE_APPLIED')


if __name__=='__main__':
    if os.geteuid() or not Path('/etc/lastvn-central-de').is_file() or sys.argv[1:] not in (['apply'],['rollback']):
        raise SystemExit('DE root: apply|rollback')
    os.umask(0o077)
    with open('/run/lock/lastos-admin.lock','a') as lock, open('/run/lastvn-hq-install.lock','a') as other:
        for f in (lock,other):
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        (install if sys.argv[1]=='apply' else rollback)()
