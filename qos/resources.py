"""LastOS adaptive CPU weights and best-effort memory protection on cgroup v2."""
import fcntl
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import time

PROC = Path('/proc')
CG = Path('/sys/fs/cgroup')
SYSTEM = CG/'system.slice'
RUN = Path('/run/lastos-resources')
APP = Path('/opt/lastos-resources')
SCRIPT = APP/'manager.py'
SERVICE = 'lastos-resources.service'
UNIT = Path('/etc/systemd/system')/SERVICE
TEMP = Path('/run/systemd/system')/SERVICE
NAMES = ('IDLE', 'NORMAL', 'HIGH', 'CRITICAL')
BACKGROUND = ('lastvn-monitor', 'lastvn-backup', 'lastvn-config-backup')
VPN = ('xray','nginx','haproxy','lastvn-front','lastvn-ws','lastvn-direct-ws','lastvn-ru6-ws')
GROUPS = {
    'DE': {'net': VPN+('lastos-limits','lastvn-hq'),
           'auth': ('lastvn-portal','lastvn-auth','lastvn-subscription'), 'bg': BACKGROUND},
    'RU': {'net': VPN+('lastvn-web-ru','lastvn-ru-relay','lastvn-ru6-egress'), 'bg': BACKGROUND}
}
# Relative weights only when there is CPU contention. Leave custom weights alone.
WEIGHTS = {
    'DE': {'net': (100,100,250,400), 'auth': (100,100,150,200), 'bg': (70,100,50,25)},
    'RU': {'net': (100,100,150,200), 'bg': (70,100,50,30)}
}
MIB = 1024**2
LOW = {'DE': {'xray':96,'nginx':32,'lastvn-portal':48,'lastos-limits':32,'lastvn-auth':32},
       'RU': {'xray':32,'nginx':16,'lastvn-web-ru':24,'lastvn-ru-relay':24}}


def role():
    de = Path('/etc/lastvn-central-de').is_file()
    ru = any(Path(p).is_file() for p in ('/etc/lastvn-web-ru.json','/usr/local/etc/xray/lastvn-ru-relay.json'))
    cpus = os.cpu_count()
    if de and cpus in (4, 5):
        return 'DE'
    if ru and not de and cpus in (1, 2):
        return 'RU'
    raise RuntimeError('UNKNOWN_VPS_ROLE_OR_CPU_COUNT')


def receive_counts():
    # NET_RX softirq invocations across all interfaces, not packet counts.
    try:
        for line in (PROC/'softirqs').read_text().splitlines():
            if line.strip().startswith('NET_RX:'):
                return list(map(int,line.split()[1:]))
    except (OSError,ValueError):
        pass
    return []


def steering(before, nic=Path('/sys/class/net/net0')):
    after=receive_counts()
    cpus=sorted(os.sched_getaffinity(0))
    counts={}
    if len(before)==len(after):
        counts={i:after[i]-before[i] for i in cpus if i<len(after) and after[i]>=before[i]}
    masks={}
    for path in sorted(nic.glob('queues/rx-*/rps_cpus')):
        try:
            masks[path.parent.name]=path.read_text().strip()
        except OSError:
            masks[path.parent.name]='unavailable'
    return dict(cpus=cpus,net_rx_delta=counts,interface=nic.name,rps=masks)


def ticks():
    return {f[0]:list(map(int,f[1:9])) for f in map(str.split,(PROC/'stat').read_text().splitlines())
            if f and f[0].startswith('cpu') and f[0][3:].isdigit()}


def sample(prev,cur):
    busy,soft,steal = [],[],[]
    for name in sorted(cur.keys() & prev.keys()):
        delta = [a-b for a,b in zip(cur[name],prev[name])]
        total = sum(delta)
        if len(delta)!=8 or total<=0 or min(delta)<0:
            continue
        busy.append(100*(total-delta[3]-delta[4]-delta[7])/total)
        soft.append(100*delta[6]/total)
        steal.append(100*delta[7]/total)
    if not busy:
        raise ValueError('NO_CPU_SAMPLE')
    mem = {f[0]:int(f[1]) for f in map(str.split,(PROC/'meminfo').read_text().splitlines())
           if f and f[0] in ('MemTotal:','MemAvailable:')}
    free = 100*mem['MemAvailable:']/mem['MemTotal:']
    psi = {}
    for key in ('cpu','memory','io'):
        try:
            row = (PROC/'pressure'/key).read_text().splitlines()[0]
            psi[key] = float(dict(x.split('=') for x in row.split()[1:])['avg10'])
        except FileNotFoundError:
            pass
    return dict(cpu=round(sum(busy)/len(busy),1),peak=round(max(busy),1),
                soft=round(max(soft),1),steal=round(max(steal),1),free=round(free,1),psi=psi)


def level(s, node, current):
    # Three independent entry thresholds. Lower exit thresholds reduce oscillation.
    values = (s['cpu'],s['peak'],s['soft'],s['steal'],100-s['free'],
              *(s['psi'].get(k,0) for k in ('cpu','memory','io')))
    thresholds = ((15,30,5,3,65,3,1,3),
                  (70 if node=='DE' else 65,85,25,10,82,15,4,12),
                  (90,99,45,20,92,35,12,30))
    scores = []
    for i,limits in enumerate(thresholds,1):
        if any(value >= limit*(.9 if current>=i else 1)
               for value,limit in zip(values,limits)):
            scores.append(i)
    return max(scores, default=0)


class Policy:
    def __init__(self):
        self.mode = 1
        self.pending = None
        self.since = 0

    def step(self,now,target):
        if target==self.mode:
            self.pending = None
        elif self.pending!=target:
            self.pending,self.since = target,now
        elif now-self.since >= (40 if target<self.mode else 4 if target==3 else 10):
            self.mode,self.pending = target,None
        return self.mode


def atomic(path,text,mode=0o600):
    tmp=path.with_name('.'+path.name+'.'+str(os.getpid()))
    with tmp.open('x') as out:
        os.fchmod(out.fileno(),mode)
        out.write(text)
    tmp.replace(path)


def params(node,mode):
    for group,units in GROUPS[node].items():
        for name in units:
            yield name,'cpu.weight',100,WEIGHTS[node][group][mode]
            if name in LOW[node]:
                yield name,'memory.low',0,LOW[node][name]*MIB*(0,0,1,2)[mode]//2


def read_value(name,field):
    parent=SYSTEM/(name+'.service')
    path=parent/field
    try:
        # Keep identity and value from the same controller file.
        with path.open() as f:
            value=f.read().strip()
            return os.fstat(f.fileno()).st_ino,('max' if value=='max' else int(value))
    except FileNotFoundError:
        return None


def put(name,field,inode,old,new):
    path=SYSTEM/(name+'.service')/field
    # Reopen without truncation. Never follow a recreated group's old journal.
    with path.open('r+') as f:
        if os.fstat(f.fileno()).st_ino!=inode or int(f.read().strip())!=old:
            raise RuntimeError('CONCURRENT_UPDATE '+name)
        f.seek(0)
        f.write(str(new))
    if read_value(name,field)!=(inode,new):
        raise RuntimeError('VERIFY_FAILED '+name)


class Controller:
    def __init__(self,node):
        self.node=node
        self.path=RUN/'changes.json'
        self.allowed={(n,f) for n,f,_,_ in params(node,1)}
        self.held=set()
        self.changes=json.loads(self.path.read_text()) if self.path.exists() else {}

    def record(self):
        atomic(self.path,json.dumps(self.changes))

    def restore(self):
        errors=[]
        for key,row in list(self.changes.items()):
            name,field=key.split('/')
            if (name,field) not in self.allowed:
                raise RuntimeError('BAD_JOURNAL')
            inode,base,last,desired=row
            try:
                cur=read_value(name,field)
                if cur and cur[0]==inode and cur[1]!=base:
                    if cur[1] in (last,desired):
                        put(name,field,inode,cur[1],base)
                    else:
                        print('PRESERVED',key,flush=True)
                del self.changes[key]
            except (OSError,RuntimeError) as exc:
                errors.append(str(exc))
        self.record()
        if errors:
            raise RuntimeError('RESTORE_PENDING '+str(errors))

    def reconcile(self,mode,dry=False):
        result={}
        for name,field,base,desired in params(self.node,mode):
            key=name+'/'+field
            cur=read_value(name,field)
            if not cur:
                continue
            inode,value=cur
            saved=self.changes.get(key)
            if saved and saved[0]!=inode:
                if not dry:
                    del self.changes[key]
                    self.record()
                saved=None
            if (saved and value!=saved[3]) or (not saved and value!=base):
                self.held.add(key)
                if saved and not dry:
                    del self.changes[key]
                    self.record()
            if key in self.held:
                result[key]=[value,'preserve']
                continue
            result[key]=[value,desired]
            if dry or desired==value:
                continue
            self.changes[key]=[inode,base,value,desired]
            self.record()
            put(name,field,inode,value,desired)
            if desired==base:
                del self.changes[key]
            else:
                self.changes[key]=[inode,base,desired,desired]
            self.record()
        return result


def run(node,trial):
    ctl=Controller(node)
    ctl.restore()
    policy=Policy()
    start=time.monotonic()
    prev=ticks()
    last=None
    try:
        while True:
            time.sleep(5 if policy.mode==0 else 2)
            now=time.monotonic()
            if trial and now-start>=600:
                break
            cur=ticks()
            signals=sample(prev,cur)
            prev=cur
            mode=policy.step(now,level(signals,node,policy.mode))
            rows=ctl.reconcile(mode)
            if last!=mode:
                print(node,NAMES[mode],signals,flush=True)
                last=mode
            atomic(RUN/'status',json.dumps(dict(node=node,mode=NAMES[mode],
                trial=trial,signals=signals,changed=sorted(ctl.changes),held=sorted(ctl.held),
                controls=len(rows),stamp=int(time.time()))))
    finally:
        ctl.restore()


def unit(trial):
    cmd=f'/usr/bin/python3 -IB {SCRIPT}'
    return f"""[Unit]
Description=LastOS adaptive resources
After=basic.target
ConditionPathExists=/sys/fs/cgroup/cgroup.controllers

[Service]
Type=exec
ExecStart={cmd} {'_trial' if trial else '_run'}
ExecStopPost={cmd} _restore
RuntimeMaxSec={'610s' if trial else 'infinity'}
TimeoutStopSec=15
UMask=0077
NoNewPrivileges=yes
ProtectHome=yes
PrivateTmp=yes
ProtectSystem=full
RestrictAddressFamilies=AF_UNIX
CPUWeight=100
MemoryMax=96M

[Install]
WantedBy=multi-user.target
"""


def system(*args):
    sp.run(['systemctl',*args],check=True,timeout=45)


def prepare(folder):
    folder.mkdir(mode=0o700,exist_ok=True)
    if folder.is_symlink() or folder.stat().st_uid or folder.stat().st_mode & 0o077:
        raise RuntimeError('UNSAFE_FOLDER')


def install(node,trial):
    if any(p.exists() or p.is_symlink() for p in (TEMP,UNIT)):
        raise RuntimeError('ALREADY_INSTALLED_USE_ROLLBACK_FIRST')
    state=sp.run(['systemctl','show',SERVICE,'-p','LoadState','--value'],
                 capture_output=True,text=True,timeout=10)
    if state.returncode not in (0,4) or state.stdout.strip()!='not-found':
        raise RuntimeError('OTHER_UNIT')
    if 'cpu' not in (CG/'cgroup.controllers').read_text().split():
        raise RuntimeError('CPU_CONTROLLER_UNAVAILABLE')
    if not any((SYSTEM/(n+'.service')).is_dir() for n,f,_,_ in params(node,1)):
        raise RuntimeError('NO_CPU_CONTROLLER_FOR_ACTIVE_SERVICES')
    prepare(APP)
    if SCRIPT.exists() and SCRIPT.read_bytes()!=Path(__file__).read_bytes():
        raise RuntimeError('OTHER_MANAGER')
    atomic(SCRIPT,Path(__file__).read_text(),0o700)
    path=TEMP if trial else UNIT
    atomic(path,unit(trial),0o644)
    try:
        system('daemon-reload')
        system('start',SERVICE)
        time.sleep(3)
        system('is-active',SERVICE)
        if not any(read_value(n,f) for n,f,_,_ in params(node,1) if f=='cpu.weight'):
            raise RuntimeError('NO_CPU_CONTROLLER_FOR_ACTIVE_SERVICES')
        if not trial:
            system('enable',SERVICE)
    except BaseException:
        rollback(node)
        raise
    print(node,'TRIAL_600S' if trial else 'AUTO_ENABLED')


def rollback(node):
    for path in (TEMP,UNIT):
        if path.is_symlink() or (path.exists() and path.read_text()!=unit(path==TEMP)):
            raise RuntimeError('OTHER_UNIT_PRESERVED')
    if TEMP.exists() or UNIT.exists():
        system('stop',SERVICE)
    Controller(node).restore()
    if UNIT.exists():
        system('disable',SERVICE)
    for path in (TEMP,UNIT):
        path.unlink(missing_ok=True)
    system('daemon-reload')
    (RUN/'status').unlink(missing_ok=True)
    print('BASELINE_RESTORED')


def main(action):
    if os.geteuid():
        sys.exit('ROOT_REQUIRED')
    if action not in ('observe','status'):
        prepare(RUN)
    if action=='_restore':
        for node in ('DE','RU'):
            if (RUN/'node').exists() and (RUN/'node').read_text()==node:
                Controller(node).restore()
        return
    node=role() if action!='rollback' or not (RUN/'node').exists() else (RUN/'node').read_text()
    if node not in GROUPS:
        raise RuntimeError('INVALID_NODE')
    if action in ('_trial','_run'):
        atomic(RUN/'node',node)
        run(node,action=='_trial')
        return
    if action=='status':
        sp.run(['systemctl','is-active',SERVICE],timeout=10)
        print('PENDING_CHANGES',len(Controller(node).changes))
        if (RUN/'status').exists():
            print('LAST_SAMPLE', (RUN/'status').read_text())
        return
    if action=='observe':
        rx=receive_counts()
        before=ticks()
        time.sleep(2)
        s=sample(before,ticks())
        print('RECEIVE',steering(rx))
        proposed=level(s,node,1)
        print(node,'SAMPLE',NAMES[proposed],s)
        for key,row in Controller(node).reconcile(proposed,True).items():
            print(key,*row)
        print('OBSERVE_ONLY')
        return
    with (RUN/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if action=='rollback':
            rollback(node)
        elif action in ('trial','enable'):
            install(node,action=='trial')
        else:
            sys.exit('observe | trial | enable | status | rollback')


if __name__=='__main__':
    os.umask(0o077)
    try:
        main(sys.argv[1] if len(sys.argv)==2 else '')
    except (RuntimeError,ValueError,OSError,sp.SubprocessError) as exc:
        sys.exit('RESOURCE_STOPPED '+str(exc))
