"""Temporary DE HTB and CPU trial. No persistent policy or service changes."""
import fcntl
import json
import os
from pathlib import Path
import re
import runpy
import socket
import subprocess as sp
import sys
import time

NAME = 'mama_test'
RATE = 15000
ROOT = Path('/run/lastvn-mama-trial')
STATE = ROOT/'restore.json'
UNIT = Path('/run/systemd/system/lastvn-mama-trial.service')
SPLIT = 'lastos-de-split.service'
CG = Path('/sys/fs/cgroup/system.slice')
HQ = Path('/opt/lastvn-hq/hq.py')
LIMITS = Path('/etc/lastos-limits.json')
POLICY = Path('/etc/lastvn-hq.json')
METER = '/usr/local/sbin/lastos-limits'
NET = {'xray','nginx','haproxy','lastvn-front','lastvn-direct','lastvn-ws',
       'lastvn-direct-ws','lastvn-ru6-ws','lastvn-ru6-egress','lastvn-ru-egress',
       'lastvn-ru-relay','lastvn-web-wg','lastvn-hq','lastos-limits'}
SERVICE = """[Unit]
Description=LastVN 15 minute mama_test trial
After=lastvn-hq.service lastos-limits.service lastos-de-split.service
BindsTo=lastvn-hq.service lastos-limits.service lastos-de-split.service
[Service]
Type=notify
TimeoutStartSec=45
RuntimeMaxSec=902
TimeoutStopSec=90
UMask=0077
ExecStart=/usr/bin/python3 -IB /run/lastvn-mama-trial/run.py run
ExecStopPost=/usr/bin/python3 -IB /run/lastvn-mama-trial/run.py restore
"""


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def system(*args):
    sp.run(['systemctl',*args],check=True,timeout=60)


def data(p):
    return json.loads(p.read_bytes())


def classes():
    rows=json.loads(sp.check_output(['tc','-j','class','show','dev','lo'],timeout=5))
    return {int(r['handle'][5:],16):r.get('options',r) for r in rows
            if r.get('kind',r.get('class'))=='htb' and r['handle'].startswith('ab00:')}


def matches(row, spec):
    return all(row.get(k)==spec[i]*125000 for i,k in enumerate(('rate','ceil')))


def layout(cfg,ports,leaf):
    p=cfg['_preferred_port']
    pool=cfg['pool']
    peak=cfg['pir']
    require(cfg['cir']==1 and p in ports and peak>=RATE,'DEMAND_QOS_OR_PIR_REQUIRED')
    # HTB counts both directions against one pool on shared NICs.
    changes=[]
    up=RATE
    if cfg['shared']:
        down=RATE+len(ports)-1
        # Keep the existing upload floor and 2x borrowing weight for this user.
        up=1
        require(pool-down>=len(ports),'INSUFFICIENT_SHARED_POOL')
        for minor,rate in [(2,pool-down),(3,down)]:
            changes.append(('1',minor,[pool//2,pool],[rate,pool],65536))
    for d,rate in [(0,up),(1,RATE)]:
        changes.append((str(2+d),leaf(p,d),[1,peak],[rate,RATE],131072))
    return changes


def push(limits):
    require(not any(x.get('reset_usage') for x in limits.values()),'PENDING_USAGE_RESET')
    runpy.run_path(METER)['push_settings'](limits)


def network_groups():
    # Resolve actual service cgroups, including units placed in nested slices.
    root=CG.parent
    units=sp.check_output(['systemctl','list-units','--type=service','--state=running',
                           '--no-legend','--plain','--no-pager','xray-*.service'],text=True,timeout=5)
    names={n+'.service' for n in NET}
    names.update(line.split()[0] for line in units.splitlines() if line.strip())
    groups={}
    for name in sorted(names):
        call=sp.run(['systemctl','show','-p','ControlGroup','--value',name],
                    capture_output=True,text=True,timeout=4)
        rel=Path(call.stdout.strip().lstrip('/'))
        if call.returncode or rel.name!=name or '..' in rel.parts:
            require(name not in ('xray.service','lastos-limits.service'),'NO_CGROUP '+name)
            continue
        folder=root/rel
        path=folder/'cpuset.cpus'
        require(path.is_file(),'CPUSET_MISSING '+name)
        original=path.read_text().strip()
        effective=(folder/'cpuset.cpus.effective').read_text().strip()
        parent=(folder.parent/'cpuset.cpus.effective').read_text().strip()
        print('CPU',name,'configured',original or 'inherit','effective',effective,'parent',parent,flush=True)
        require(parent=='0-4','PARENT_CPU_LIMIT '+str(rel)+' '+parent)
        if effective=='0-4':
            continue
        require(original and effective==original,'CPUSET_CONFLICT '+str(rel))
        groups[str(rel)]=[folder.stat().st_ino,original]
    return groups


def expand(groups):
    for name,(ino,original) in groups.items():
        folder=CG.parent/name
        path=folder/'cpuset.cpus'
        require(folder.stat().st_ino==ino and path.read_text().strip()==original,'SERVICE_CHANGED '+name)
        path.write_text('0-4\n')
        require((folder/'cpuset.cpus.effective').read_text().strip()=='0-4','CPUSET_FAILED '+name)


def begin():
    require(not STATE.exists(),'RESTORE_PENDING')
    require(Path('/sys/devices/system/cpu/online').read_text().strip()=='0-4','FIVE_VCPU_REQUIRED')
    require('NET_0_2_4 ' in Path('/run/lastos-de-split/ready').read_text(),'SPLIT_NOT_READY')
    require((CG/SPLIT/'cgroup.freeze').read_text().strip()=='0','SPLIT_ALREADY_FROZEN')
    require('# Demand scheduling by HTB' in HQ.read_text(),'DEMAND_QOS_REQUIRED')
    h=runpy.run_path(str(HQ))
    require(h['owned']() and Path('/run/lastvn-hq/ready').exists(),'HQ_NOT_READY')
    limits=data(LIMITS)
    policy=data(POLICY)
    (cfg,ports),_=h['plan']()
    owner=limits.get(NAME,{})
    require(owner.get('port') and not owner.get('blocked') and
            owner['port']==cfg.get('_preferred_port'),'OWNER_NOT_ACTIVE')
    changes=layout(cfg,ports,h['leaf'])
    before=classes()
    require(all(matches(before.get(m,{}),old) for _,m,old,_,_ in changes),'CUSTOM_HTB')
    groups=network_groups()
    require(data(LIMITS)==limits and data(POLICY)==policy,'CONFIG_CHANGED')
    state=dict(groups=groups,changes=changes,port=owner['port'],cap=owner.get('mbps',0))
    tmp=STATE.with_suffix('.tmp')
    tmp.write_text(json.dumps(state))
    tmp.replace(STATE)
    system('freeze',SPLIT)
    expand(groups)
    for parent,m,_,new,q in changes:
        h['htb'](parent,m,*new,'change',q)
    after=classes()
    require(all(matches(after.get(m,{}),new) for _,m,_,new,_ in changes),'HTB_FAILED')
    if state['cap']:
        # In-memory override only. Preserve quotas and permanent limits.
        push({**limits,NAME:dict(owner,mbps=0)})
    return limits,policy,changes


def restore():
    if not STATE.exists():
        return
    state=data(STATE)
    errors=[]
    def attempt(fn,*args):
        try:
            fn(*args)
        except Exception as exc:
            errors.append(type(exc).__name__)
    for name,previous in state['groups'].items():
        def reset():
            if isinstance(previous,int):
                folder,ino,original=CG/name,previous,'0-2,4'
            else:
                folder=CG.parent/name
                ino,original=previous
            path=folder/'cpuset.cpus'
            if path.exists() and folder.stat().st_ino==ino and path.read_text().strip()=='0-4':
                path.write_text(original+'\n')
                require(path.read_text().strip()==original,'CPU_RESTORE_FAILED '+name)
        attempt(reset)
    attempt(system,'thaw',SPLIT)
    if state['cap']:
        def caps():
            push(data(LIMITS))
        attempt(caps)
    def queues():
        h=runpy.run_path(str(HQ))
        if not h['owned']():
            return
        now=classes()
        for parent,m,old,new,q in reversed(state['changes']):
            if matches(now.get(m,{}),new):
                attempt(h['htb'],parent,m,*old,'change',q)
    attempt(queues)
    require(not errors,'RESTORE_PENDING '+str(errors))
    STATE.unlink()
    print('MAMA_TRIAL_RESTORED',flush=True)


def run():
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        limits,policy,changes=begin()
    end=time.monotonic()+900
    with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as sock:
        address=os.environ['NOTIFY_SOCKET']
        sock.sendto(b'READY=1', '\0'+address[1:] if address.startswith('@') else address)
    port=limits[NAME]['port']
    peaks={}
    while time.monotonic()<end:
        time.sleep(min(5,max(0,end-time.monotonic())))
        try:
            stats=Path('/run/lastvn-hq/lastvn.prom').read_text()
            stamp=re.search(r'^lastvn_sample_timestamp_seconds (\d+)$',stats,re.M)
            if stamp and 0<=time.time()-int(stamp[1])<10 and time.monotonic()>end-890:
                for direction,value in re.findall(
                        rf'^lastvn_bps\{{port="{port}",direction="(upload|download)"\}} ([0-9.]+)$',stats,re.M):
                    peaks[direction]=max(peaks.get(direction,0),round(float(value)/1e6,2))
        except (OSError,ValueError):
            pass
        if data(LIMITS)!=limits or data(POLICY)!=policy:
            print('CONFIG_CHANGED_ENDING_TRIAL')
            return
        current=classes()
        if not all(matches(current.get(m,{}),new) for _,m,_,new,_ in changes):
            print('HTB_CHANGED_ENDING_TRIAL')
            return
    print('MAMA_PEAK_Mbps',peaks or 'NO_SAMPLES',flush=True)


def main():
    os.umask(0o077)
    require(os.geteuid()==0 and Path('/etc/lastvn-central-de').is_file(),'DE_ROOT_REQUIRED')
    op=sys.argv[1:]
    if op==['restore']:
        restore()
    elif op==['run']:
        run()
    elif op==['start']:
        ROOT.mkdir(mode=0o700,exist_ok=True)
        require(not ROOT.is_symlink() and ROOT.stat().st_uid==0 and not ROOT.stat().st_mode&0o077,'UNSAFE_DIR')
        with open(ROOT/'setup.lock','a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            require(not STATE.exists(),'ACTIVE_OR_RESTORE_PENDING')
            for service in (SPLIT,'lastvn-hq','lastos-limits'):
                system('is-active','--quiet',service)
            require(not Path('/etc/systemd/system',UNIT.name).exists() and not UNIT.is_symlink()
                    and (not UNIT.exists() or UNIT.read_text()==SERVICE),'UNIT_CONFLICT')
            (ROOT/'run.py').write_bytes(Path(__file__).read_bytes())
            UNIT.write_text(SERVICE)
            UNIT.chmod(0o644)
            system('daemon-reload')
            try:
                system('start',UNIT.name)
            except sp.CalledProcessError:
                sp.run(['journalctl','-u',UNIT.name,'-n','38','--no-pager','-o','cat'])
                sys.exit('TRIAL_START_FAILED')
            print('MAMA_TRIAL_ACTIVE 900s 15000Mbps NET_CPU_0-4')
    else:
        sys.exit('Use start')


if __name__=='__main__':
    main()
