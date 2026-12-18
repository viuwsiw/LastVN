"""One-shot Linux TCP autotuning and receive steering. No remote connections."""
import json
import os
from pathlib import Path
import re
import subprocess
import sys

STATE = Path('/run/lastvn-perf.json')
NIC = Path('/sys/class/net/net0/queues')
TCP = Path('/proc/sys/net/ipv4')
MIB = 1024**2


def cpu_mask(cpus):
    bits = sum(1 << cpu for cpu in set(cpus))
    return ','.join(f'{(bits>>shift)&0xffffffff:08x}'
                    for shift in range(32*((bits.bit_length()-1)//32),-1,-32))


def ceiling(rows, ram):
    # TCP auto-tuning still chooses each flow's window. Allow two bandwidth-
    # delay products at 2 Gbit/s, subject to a per-socket memory ceiling.
    samples = sorted(float(x) for x in re.findall(r'\brtt:([0-9.]+)/',rows)
                     if 1 <= float(x) <= 1000)
    rtt = samples[(len(samples)*9-1)//10] if samples else 100
    cap = min(128*MIB, ram//64)
    return min(cap,max(16*MIB,int(2*250000*rtt)))


def plan():
    rows = subprocess.check_output(['ss','-HntiO','state','established',
        '( sport = :443 or sport = :19450 or sport = :19443 or sport = :2443 )'],
        text=True, timeout=5)
    ram = int(Path('/proc/meminfo').read_text().split()[1])*1024
    size = ceiling(rows,ram)
    desired = {}
    for knob in ('tcp_rmem','tcp_wmem'):
        path = TCP/knob
        low,default,high = map(int,path.read_text().split())
        if high < size and high >= 1024*1024:
            desired[path] = f'{low} {default} {size}'
    for knob in ('tcp_moderate_rcvbuf','tcp_window_scaling'):
        desired[TCP/knob] = '1'
    qs = list(NIC.glob('rx-*/rps_cpus'))
    cpus = os.sched_getaffinity(0)
    if len(qs)==1 and len(cpus)>1 and not int(qs[0].read_text().strip().replace(',',''),16):
        desired[qs[0]] = cpu_mask(cpus)
    return desired


def current(p):
    return ' '.join(p.read_text().split())


def restore(state):
    for name,(before,after) in reversed(list(state.items())):
        path = Path(name)
        if path.exists() and current(path)==after:
            path.write_text(before+'\n')


def apply(desired):
    if STATE.exists():
        raise RuntimeError('Profile already active')
    state = {}
    try:
        for path,value in desired.items():
            prior = current(path)
            if value == prior:
                continue
            path.write_text(value+'\n')
            state[str(path)] = [prior,current(path)]
        STATE.write_text(json.dumps(state))
    except BaseException:
        restore(state)
        raise
    print('Network settings updated:',len(state))


if __name__=='__main__':
    os.umask(0o077)
    if sys.argv[1:] == ['start']:
        apply(plan())
    elif sys.argv[1:] == ['stop'] and STATE.exists():
        restore(json.loads(STATE.read_bytes()))
        STATE.unlink()
