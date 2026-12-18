"""Passive TCP observation on DE. No remote connections or identifiers in output."""
from collections import Counter, deque
from ipaddress import ip_address
from pathlib import Path
import re
import subprocess
import time

# Server-side sockets only. The client side of each localhost pair is skipped.
PORTS={19450:'ws1',19449:'local1',16201:'local2',2443:'tcp',29443:'xhttp',443:'shared',19443:'tls'}
KEYS='bytes_received bytes_acked bytes_retrans bytes_sent'.split()
PATTERN=re.compile(r'\b('+'|'.join(KEYS)+r'):(\d+)')


def parse(rows):
    result={}
    matched=False
    for line in rows.splitlines():
        f=line.split()
        if len(f)<5 or f[0]!='ESTAB':
            continue
        cookie=re.search(r'\bsk:([\da-fA-F]+)',line)
        if not cookie:
            continue
        try:
            port=int(f[3].rsplit(':',1)[1])
            peer=ip_address(f[4].rsplit(':',1)[0].strip('[]').split('%')[0])
        except ValueError:
            continue
        peer=getattr(peer,'ipv4_mapped',None) or peer
        group=PORTS.get(port)
        if group is None:
            if '"xray"' not in line or not peer.is_global:
                continue
            group='wan'
        matched=True
        stats={k:int(v) for k,v in PATTERN.findall(line)}
        if not stats:
            continue
        stats['recvq']=int(f[1])
        stats['sendq']=int(f[2])
        result[group,cookie[1]]=stats
    if matched and not result:
        raise RuntimeError('SS_BYTE_COUNTERS_UNAVAILABLE')
    return result


def sample():
    rows=subprocess.check_output(['ss','-HntieOp'],text=True,timeout=5,stderr=subprocess.DEVNULL)
    soft=[int(line.split()[2],16) for line in Path('/proc/net/softnet_stat').read_text().splitlines()]
    lines=Path('/proc/net/netstat').read_text().splitlines()
    ext=next(dict(zip(names.split()[1:],map(int,values.split()[1:])))
             for names,values in zip(lines[::2],lines[1::2]) if names.startswith('TcpExt:'))
    return time.monotonic(),parse(rows),sum(soft),ext['TCPRcvQDrop']


def diff(old,new):
    scale=8e-6/(new[0]-old[0])
    result=Counter()
    for (group,cookie),stats in new[1].items():
        prev=old[1].get((group,cookie))
        if prev is None:
            # Unknown start time. Do not count historical bytes as a one-second burst.
            continue
        for key in KEYS:
            result[group,key]+=max(0,stats.get(key,0)-prev.get(key,0))*scale
        for key in ('recvq','sendq'):
            result[group,key]+=stats[key]/1024
    result['squeeze']=max(0,new[2]-old[2])
    result['drop']=max(0,new[3]-old[3])
    return result


def peak(row):
    # 443 is shared and may include traffic unrelated to these tunnels.
    return max(row[g,'bytes_received'] for g in ('ws1','local1','local2','tcp','xhttp'))


def display(t,r):
    def rates(group):
        return '/'.join(f'{r[group,key]:.1f}' for key in KEYS[:3])
    def rx(group):
        return f"{r[group,'bytes_received']:.1f}"
    print(f'{t:3}',rates('ws1'),rx('local1'),rx('local2'),rx('tcp'),rx('xhttp'),
          rates('shared'),rates('wan'),
          *(round(r[g,k]) for g,k in [('ws1','recvq'),('local1','recvq'),('wan','sendq')]),
          r['drop'],r['squeeze'],flush=True)


def watch():
    print('PASSIVE 120s max | Mbps RX/ACKedTX/reTX | all users, surviving TCP sockets',flush=True)
    print('sec 19450       19449 16201 2443 29443 443         XrayWAN     QKiB:19450 19449 WANtx drop squeeze',flush=True)
    old=sample()
    start=old[0]
    prior=deque(maxlen=4)
    trigger=None
    upload=download=0
    while old[0]-start<120:
        time.sleep(1)
        new=sample()
        row=diff(old,new)
        old=new
        t=round(new[0]-start)
        upload=max(upload,peak(row))
        download=max(download,row['ws1','bytes_acked'],row['local2','bytes_acked'])
        if trigger is None:
            prior.append((t,row))
            if peak(row)<50:
                continue
            trigger=new[0]
            for item in prior:
                display(*item)
        else:
            display(t,row)
            if new[0]-trigger>=20:
                break
    if trigger is None:
        for item in prior:
            display(*item)
        print('NO_SUSTAINED_RX_WINDOW')
    print('Peak sampled RX',round(upload,1),'WS ACKedTX',round(download,1),'Mbps')


if __name__=='__main__':
    try:
        watch()
    except RuntimeError as err:
        raise SystemExit(str(err))
    except (OSError,subprocess.SubprocessError,KeyError,StopIteration,ValueError) as err:
        raise SystemExit('READ_FAILED '+type(err).__name__)
