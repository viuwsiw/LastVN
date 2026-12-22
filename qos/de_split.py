"""LastOS DE 3+1. Reconcile systemd cgroups, including Docker scopes."""
import fcntl
import hashlib
from collections import deque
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
PREVIOUS = Path('/opt/lastos-de-split.v1.py')
V1 = 'f927ab4da668d0feb6693a2a6ca6ce628c49ef3090cc25bbcc582ca544551f1c'
STATS = RUN/'minute'
DNS = {'systemd-resolved','dnsmasq','unbound','named','bind9','dnscrypt-proxy','coredns'}
NET = DNS | set('''xray nginx haproxy lastvn-front lastvn-direct lastvn-ws lastvn-direct-ws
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


def counters():
    stat = [list(map(int,line.split()[1:9])) for line in Path('/proc/stat').read_text().splitlines()
            if line.split()[0] in ('cpu0','cpu1','cpu2','cpu3')]
    soft = [line.split() for line in Path('/proc/net/softnet_stat').read_text().splitlines()]
    tcp = [line.split() for line in Path('/proc/net/snmp').read_text().splitlines()
           if line.startswith('Tcp:')]
    return stat, (int(tcp[1][tcp[0].index('RetransSegs')]),
                  sum(int(r[1],16) for r in soft),sum(int(r[2],16) for r in soft))


def monitor(history, seconds):
    # Local aggregate kernel counters only. A missing metric must never stop CPU assignment.
    try:
        prev, base = counters()
        for _ in range(seconds):
            time.sleep(1)
            cur, now = counters()
            cpu = []
            for a,b in zip(prev,cur):
                d = [v-u for u,v in zip(a,b)]
                total = max(1,sum(d))
                cpu.append([round(100*x/total,1) for x in
                            (sum(d)-d[3]-d[4]-d[7],d[7],d[6])])
            history.append((cpu, [max(0,b-a) for a,b in zip(base,now)]))
            prev,base = cur,now
        peak = [max(sample[i][0] for sample,_ in history) for i in range(4)]
        steal,softirq = [max(c[i] for sample,_ in history for c in sample) for i in (1,2)]
        totals = [sum(ds[i] for _,ds in history) for i in range(3)]
        save(STATS, json.dumps(dict(timestamp=int(time.time()),samples=len(history),
            peak_busy_pct=peak,peak_steal_pct=steal,peak_softirq_pct=softirq,
            tcp_retrans=totals[0],softnet_drops=totals[1],time_squeeze=totals[2])).encode())
    except (OSError,ValueError,IndexError):
        time.sleep(2)


def run():
    restore()
    rows = {}
    history = deque(maxlen=60)
    STATS.unlink(missing_ok=True)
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
        monitor(history,10)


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


def wait_ready():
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


def replace_manager(action):
    require(not UNIT.is_symlink() and UNIT.read_text()==SERVICE,'OTHER_UNIT')
    require(not SCRIPT.is_symlink() and not PREVIOUS.is_symlink(),'OTHER_SCRIPT')
    old = SCRIPT.read_bytes()
    source = Path(__file__).read_bytes()
    if action=='upgrade':
        require(hashlib.sha256(old).hexdigest()==V1,'EXPECTED_V1')
        require(not PREVIOUS.exists() or PREVIOUS.read_bytes()==old,'OTHER_BACKUP')
        save(PREVIOUS,old,0o700)
        target = source
    else:
        require(old==source and PREVIOUS.stat().st_uid==0,'OTHER_SCRIPT')
        target = PREVIOUS.read_bytes()
        require(hashlib.sha256(target).hexdigest()==V1,'OTHER_BACKUP')
    system('stop',NAME)
    try:
        restore()
        save(SCRIPT,target,0o700)
        system('start',NAME)
        wait_ready()
    except BaseException:
        system('stop',NAME)
        save(SCRIPT,old,0o700)
        system('start',NAME)
        raise
    print('DE_SPLIT_V2' if action=='upgrade' else 'DE_SPLIT_V1')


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
        if action=='status':
            system('is-active',NAME)
            print(READY.read_text() if READY.exists() else 'STARTING')
            print(STATS.read_text() if STATS.exists() else 'COLLECTING')
            return
        require(action in ('apply','upgrade','revert'),'apply | upgrade | revert | status | rollback')
        require(Path('/etc/lastvn-central-de').is_file() and
                Path('/sys/devices/system/cpu/online').read_text().strip()=='0-3','DE_4_CPU_REQUIRED')
        require('cpuset' in (ROOT/'cgroup.controllers').read_text().split(),'CPUSET_REQUIRED')
        if action in ('upgrade','revert'):
            return replace_manager(action)
        require(not UNIT.exists() and not UNIT.is_symlink(),'ALREADY_INSTALLED')
        src = Path(__file__).read_bytes()
        require(not SCRIPT.is_symlink() and (not SCRIPT.exists() or SCRIPT.read_bytes()==src),'OTHER_SCRIPT')
        READY.unlink(missing_ok=True)
        save(SCRIPT,src,0o700)
        save(UNIT,SERVICE.encode(),0o644)
        try:
            system('daemon-reload')
            system('enable','--now',NAME)
            wait_ready()
        except BaseException:
            rollback()
            raise


if __name__=='__main__':
    os.umask(0o077)
    main(sys.argv[1])
