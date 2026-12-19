"""LastOS DE 3+1. Reconcile systemd cgroups, including Docker scopes."""
import fcntl
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import time

NAME = 'lastos-de-split.service'
UNIT = Path('/etc/systemd/system')/NAME
SCRIPT = Path('/opt/lastos-de-split.py')
RUN = Path('/run/lastos-de-split')
LOG = RUN/'original.json'
READY = RUN/'ready'
ROOT = Path('/sys/fs/cgroup')
SYS = ROOT/'system.slice'
NET = set('''xray nginx haproxy lastvn-front lastvn-direct lastvn-ws lastvn-direct-ws
lastvn-ru6-ws lastvn-ru6-egress lastvn-ru-egress lastvn-ru-relay lastvn-web-wg
lastvn-hq lastos-limits hysteria-server hysteria sing-box'''.split())
SERVICE = f"""[Unit]
Description=LastOS DE CPU split
After=basic.target xray.service nginx.service docker.service
ConditionPathExists=/etc/lastvn-central-de

[Service]
Type=exec
AllowedCPUs=3
ExecStart=/usr/bin/python3 -IB {SCRIPT} run
ExecStopPost=/usr/bin/python3 -IB {SCRIPT} restore
NoNewPrivileges=yes
ProtectHome=yes
UMask=0077

[Install]
WantedBy=multi-user.target
"""


def require(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def save(path, data, mode=0o600):
    tmp = path.with_suffix('.tmp.'+str(os.getpid()))
    with tmp.open('xb') as f:
        os.fchmod(f.fileno(),mode)
        f.write(data)
    tmp.replace(path)


def targets():
    for group in [ROOT/'user.slice', ROOT/'machine.slice', *SYS.glob('*.scope'),
                  *SYS.glob('*.service'), *SYS.glob('*.slice/*.service')]:
        if group.name == NAME:
            continue
        name = group.stem.split('@')[0]
        mask = '0-2' if name in NET or name.startswith(('xray-','hysteria-')) else '3'
        yield group/'cpuset.cpus',mask
    for p in Path('/sys/class/net/net0/queues').glob('rx-*/rps_cpus'):
        yield p,'7'


def value(p):
    v = p.read_text().strip()
    return format(int(v,16),'x') if p.name=='rps_cpus' else v


def journal():
    return json.loads(LOG.read_text()) if LOG.exists() else {}


def commit(rows):
    save(LOG,json.dumps(rows).encode())


def restore():
    rows = journal()
    for key,(ino,old,want) in list(rows.items()):
        p = Path(key)
        try:
            if p.stat().st_ino==ino and value(p)==want:
                p.write_text(old+'\n')
                require(value(p)==old,'RESTORE_FAILED '+key)
        except FileNotFoundError:
            pass
        del rows[key]
        commit(rows)
    READY.unlink(missing_ok=True)


def run():
    restore()
    rows = {}
    while True:
        live = set()
        network = []
        docker = 0
        for p,want in targets():
            key = str(p)
            try:
                ino = p.stat().st_ino
                old = value(p)
                live.add(key)
                prev = rows.get(key)
                if old!=want:
                    if prev and prev[0]==ino:
                        # An administrator changed this group during the run.
                        if old!=prev[1]:
                            continue
                    elif p.name=='cpuset.cpus' and old not in ('','0-3'):
                        continue
                    rows[key] = [ino,old,want]
                    commit(rows)
                    if p.stat().st_ino!=ino or value(p)!=old:
                        continue
                    p.write_text(want+'\n')
                    require(value(p)==want,'WRITE_FAILED '+key)
                if p.name=='cpuset.cpus':
                    effective = (p.parent/'cpuset.cpus.effective').read_text().strip()
                    require(effective==want,'PARENT_CPU_CONFLICT '+key)
                    if want=='0-2':
                        network.append(p.parent.name)
                    if p.parent.name.startswith('docker-'):
                        docker+=1
            except FileNotFoundError:
                continue
        if rows.keys()-live:
            rows = {k:v for k,v in rows.items() if k in live}
            commit(rows)
        if 'xray.service' not in network or 'nginx.service' not in network:
            READY.unlink(missing_ok=True)
            time.sleep(2)
            continue
        save(READY,('NET_0_2 '+' '.join(sorted(network))+' OTHER_3 DOCKER_SCOPES='+str(docker)).encode())
        time.sleep(10)


def system(*args):
    sp.run(['systemctl',*args],check=True,timeout=60)


def rollback():
    require(UNIT.read_text()==SERVICE,'OTHER_UNIT')
    system('stop',NAME)
    restore()
    system('disable',NAME)
    UNIT.unlink()
    system('daemon-reload')
    print('DE_SPLIT_RESTORED')


def main(action):
    require(os.geteuid()==0,'ROOT_REQUIRED')
    RUN.mkdir(mode=0o700,exist_ok=True)
    require(not RUN.is_symlink() and RUN.stat().st_uid==0 and not RUN.stat().st_mode & 0o077,'BAD_RUN')
    if action=='restore':
        return restore()
    if action=='run':
        require(Path('/sys/devices/system/cpu/online').read_text().strip()=='0-3','DE_4_CPU_REQUIRED')
        return run()
    with (RUN/'lock').open('a') as f:
        fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if action=='rollback':
            return rollback()
        require(action=='apply','apply | rollback')
        require(Path('/etc/lastvn-central-de').is_file() and
                Path('/sys/devices/system/cpu/online').read_text().strip()=='0-3','DE_4_CPU_REQUIRED')
        require('cpuset' in (ROOT/'cgroup.controllers').read_text().split(),'CPUSET_REQUIRED')
        require(not UNIT.exists() and not UNIT.is_symlink(),'ALREADY_INSTALLED')
        src = Path(__file__).read_bytes()
        require(not SCRIPT.is_symlink() and (not SCRIPT.exists() or SCRIPT.read_bytes()==src),'OTHER_SCRIPT')
        READY.unlink(missing_ok=True)
        save(SCRIPT,src,0o700)
        save(UNIT,SERVICE.encode(),0o644)
        try:
            system('daemon-reload')
            system('enable','--now',NAME)
            for _ in range(60):
                time.sleep(.25)
                if READY.exists():
                    pg = sp.check_output(['docker','inspect','--format','{{.State.Pid}}','lastvn-pg17-db-1'],text=True,timeout=5).strip()
                    require(int(pg)>0 and any(line.split()[-1]=='3' for line in
                            Path('/proc',pg,'status').read_text().splitlines()
                            if line.startswith('Cpus_allowed_list:')),'POSTGRES_CPUSET_MISSING')
                    print('POSTGRES_CPU_3')
                    print(READY.read_text())
                    return
            raise RuntimeError('START_FAILED')
        except BaseException:
            rollback()
            raise


if __name__=='__main__':
    os.umask(0o077)
    main(sys.argv[1])
