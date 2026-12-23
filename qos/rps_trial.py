"""One five-minute DE or RU receive steering window. Never modify persistent settings."""
import fcntl
import os
from pathlib import Path
import secrets
import subprocess as sp
import sys

NIC=Path('/sys/class/net/net0')
MASK=NIC/'queues/rx-0/rps_cpus'
ROOT=Path('/run/lastvn-rps-trial')
STATE=ROOT/'active'
SCRIPT=ROOT/'rps.py'


def mask():
    return int(MASK.read_text().strip().replace(',',''),16)


PROC=Path('/proc')


def receive_cpu():
    device=(NIC/'device').resolve().name
    names={'net0-rx-0','net0-TxRx-0'}
    if device.startswith('virtio') and device[6:].isdigit():
        names.add(device+'-input.0')
    matches=[]
    for line in (PROC/'interrupts').read_text().splitlines():
        n,_,info=line.partition(':')
        if n.strip().isdigit() and info.split() and info.split()[-1] in names:
            matches.append(n.strip())
    if len(matches)!=1:
        raise RuntimeError('NO_UNIQUE_RX_IRQ')
    affinity=(PROC/'irq'/matches[0]/'effective_affinity_list').read_text().strip()
    if affinity not in ('0','1','2','3'):
        raise RuntimeError('NO_SINGLE_RX_CPU')
    return int(affinity)


def describe():
    print('RPS_MASK',hex(mask()),'TRIAL',STATE.exists())
    for name in ('xray','nginx','haproxy','lastvn-hq','lastvn-portal','lastvn-ru6-egress','lastvn-ru6-ws','lastvn-ru-relay','lastvn-web-ru'):
        result=sp.run(['systemctl','show',name,'-p','MainPID','--value'],
                      capture_output=True,text=True,timeout=5)
        pid=result.stdout.strip()
        if pid.isdigit() and int(pid)>0:
            try:
                print(name,'MainPID CPUs',sorted(os.sched_getaffinity(int(pid))))
            except ProcessLookupError:
                pass


def arm(token):
    unit='lastvn-rps-restore-'+token
    sp.run(['systemd-run','--quiet','--unit='+unit,'--on-active=300s',
            '--timer-property=AccuracySec=1s','/usr/bin/python3','-IB',
            str(SCRIPT),'rollback',token],check=True,timeout=15)
    sp.run(['systemctl','is-active','--quiet',unit+'.timer'],check=True,timeout=10)


def rollback(token=None):
    if not STATE.exists():
        print('NO_ACTIVE_RPS_TRIAL')
        return
    active,index,*saved=STATE.read_text().split()
    expected=int(saved[0]) if saved else 15  # legacy trial
    if token and active!=token:
        return
    if index!=(NIC/'ifindex').read_text().strip() or mask() not in (0,expected):
        STATE.unlink()
        print('RPS_LATER_CHANGE_PRESERVED')
        return
    if mask()==expected:
        MASK.write_text('0\n')
    if mask()!=0:
        raise RuntimeError('RESTORE_FAILED')
    STATE.unlink()
    print('RPS_RESTORED')


def start(game=False,ru=False):
    expected={0,1} if ru else {0,1,2,3}
    if STATE.exists():
        raise RuntimeError('TRIAL_ALREADY_ACTIVE')
    if (os.sched_getaffinity(0)!=expected or list((NIC/'queues').glob('rx-*'))!=[MASK.parent]
            or mask()!=0 or Path('/run/lastvn-perf.json').exists()):
        raise RuntimeError('EXPECTED_NET0_SINGLE_RX_TWO_CPUS_RPS_OFF' if ru else 'EXPECTED_NET0_SINGLE_RX_FOUR_CPUS_RPS_OFF')
    if Path('/run/lastvn-fq-trial/active').exists():
        raise RuntimeError('FQ_TRIAL_ACTIVE')
    cpu=receive_cpu() if game else None
    if game and cpu not in expected:
        raise RuntimeError('RX_CPU_OUT_OF_RANGE')
    target=sum(1<<i for i in expected if i!=cpu)
    token=secrets.token_hex(8)
    index=(NIC/'ifindex').read_text().strip()
    # Timer survives the console closing. An older timer cannot end a newer trial.
    tmp=ROOT/'new'
    tmp.write_bytes(Path(__file__).read_bytes())
    tmp.replace(SCRIPT)
    arm(token)
    if mask()!=0 or index!=(NIC/'ifindex').read_text().strip():
        raise RuntimeError('CONCURRENT_UPDATE')
    if game and receive_cpu()!=cpu:
        raise RuntimeError('RX_IRQ_MOVED')
    tmp.write_text(f'{token} {index} {target}')
    tmp.replace(STATE)
    try:
        MASK.write_text(f'{target:x}\n')
        if mask()!=target:
            raise RuntimeError('RPS_MASK_REJECTED')
    except BaseException:
        rollback(token)
        raise
    print('RPS_ACTIVE_300S net0 rx-0',hex(target),'IRQ_CPU',cpu,
          'RPS_CPUS',[i for i in range(4) if (1<<i)&target])


if __name__=='__main__':
    de=Path('/etc/lastvn-central-de').is_file()
    ru=not de and any(Path(p).is_file() for p in ('/etc/lastvn-web-ru.json','/usr/local/etc/xray/lastvn-ru-relay.json'))
    if os.geteuid() or not (de or ru or sys.argv[1:2]==['rollback']):
        sys.exit('DE or RU root only')
    os.umask(0o077)
    ROOT.mkdir(mode=0o700,exist_ok=True)
    if ROOT.is_symlink() or ROOT.stat().st_uid or ROOT.stat().st_mode & 0o077:
        sys.exit('UNSAFE_TRIAL_FOLDER')
    with (ROOT/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        try:
            if sys.argv[1:]==['start']:
                start(ru=ru)
            elif sys.argv[1:]==['game']:
                describe()
                start(game=True,ru=ru)
            elif sys.argv[1:2]==['rollback'] and len(sys.argv) in (2,3):
                rollback(*sys.argv[2:])
            elif sys.argv[1:]==['status']:
                describe()
            else:
                sys.exit('game | start | rollback | status')
        except (RuntimeError,sp.SubprocessError,OSError) as exc:
            sys.exit('RPS_STOPPED '+str(exc))
