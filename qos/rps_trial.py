"""One five-minute DE receive steering window. Never modify persistent settings."""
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
    active,index=STATE.read_text().split()
    if token and active!=token:
        return
    if index!=(NIC/'ifindex').read_text().strip() or mask() not in (0,15):
        STATE.unlink()
        print('RPS_LATER_CHANGE_PRESERVED')
        return
    if mask()==15:
        MASK.write_text('0\n')
    if mask()!=0:
        raise RuntimeError('RESTORE_FAILED')
    STATE.unlink()
    print('RPS_RESTORED')


def start():
    if STATE.exists():
        raise RuntimeError('TRIAL_ALREADY_ACTIVE')
    if (os.sched_getaffinity(0)!={0,1,2,3} or list((NIC/'queues').glob('rx-*'))!=[MASK.parent]
            or mask()!=0 or Path('/run/lastvn-perf.json').exists()):
        raise RuntimeError('EXPECTED_NET0_SINGLE_RX_FOUR_CPUS_RPS_OFF')
    token=secrets.token_hex(8)
    index=(NIC/'ifindex').read_text().strip()
    # Timer survives the console closing. An older timer cannot end a newer trial.
    tmp=ROOT/'new'
    tmp.write_bytes(Path(__file__).read_bytes())
    tmp.replace(SCRIPT)
    arm(token)
    if mask()!=0 or index!=(NIC/'ifindex').read_text().strip():
        raise RuntimeError('CONCURRENT_UPDATE')
    STATE.write_text(token+' '+index)
    try:
        MASK.write_text('f\n')
        if mask()!=15:
            raise RuntimeError('RPS_MASK_REJECTED')
    except BaseException:
        rollback(token)
        raise
    print('RPS_ACTIVE_300S net0 rx-0 CPUs 0-3')


if __name__=='__main__':
    if os.geteuid() or not Path('/etc/lastvn-central-de').is_file():
        sys.exit('DE root only')
    os.umask(0o077)
    ROOT.mkdir(mode=0o700,exist_ok=True)
    if ROOT.is_symlink() or ROOT.stat().st_uid or ROOT.stat().st_mode & 0o077:
        sys.exit('UNSAFE_TRIAL_FOLDER')
    with (ROOT/'lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        try:
            if sys.argv[1:]==['start']:
                start()
            elif sys.argv[1:2]==['rollback'] and len(sys.argv) in (2,3):
                rollback(*sys.argv[2:])
            elif sys.argv[1:]==['status']:
                print('RPS_MASK',hex(mask()),'TRIAL',STATE.exists())
            else:
                sys.exit('start | rollback | status')
        except (RuntimeError,sp.SubprocessError,OSError) as exc:
            sys.exit('RPS_STOPPED '+str(exc))
