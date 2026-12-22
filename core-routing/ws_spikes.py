"""Passive DE timing report. No payloads, remote probes or client identifiers."""
import json
from collections import Counter, defaultdict
from pathlib import Path
import re
import subprocess
import socket
import struct
import time


def totals():
    result = {}
    for filename in ('netstat', 'snmp'):
        lines = (Path('/proc/net') / filename).read_text().splitlines()
        for keys, values in zip(lines[::2], lines[1::2]):
            if keys.startswith(('TcpExt:', 'Tcp:')):
                result.update(zip(keys.split()[1:], map(int, values.split()[1:])))
    return tuple(result[k] for k in ('TCPTimeouts', 'RetransSegs', 'TCPSynRetrans', 'TCPAbortOnTimeout'))


def decode(row, detailed=False):
    # Linux inet_diag_msg and aligned rtattrs. INET_DIAG_INFO is tcp_info.
    start = 72
    while start+4 <= len(row):
        size, kind = struct.unpack_from('=HH', row, start)
        if size < 4 or start+size > len(row):
            raise ValueError('bad diagnostic attribute')
        if kind == 2 and size >= 108:
            info = row[start+4:start+size]
            src, dst = struct.unpack_from('!HH',row,4)
            inode,rx = [struct.unpack_from('=I',row,i)[0] for i in (68,56)]
            if src==WS:
                group='WS'
            elif src in (19449,16201,16099):
                group='LOCAL'
            elif inode in OWNERS and dst in (80,443):
                group=OWNERS[inode]
            else:
                return None
            if len(info)<160:
                return None
            rtt,retrans,sent,unsent = [struct.unpack_from('=I',info,i)[0] for i in (68,100,156,144)]
            return (group,row[44:52]),(rtt,retrans,sent,unsent,rx,row[1])
        start += (size+3) & ~3


def snapshot(detailed=False):
    data = {}
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 4) as sock:
        sock.settimeout(2)
        for family in (socket.AF_INET, socket.AF_INET6):
            states = sum(1<<i for i in (1,2,3,4,5,8,9,11))
            req = struct.pack('=BBBBI48x',family,6,2,0,states)
            sock.sendto(struct.pack('=IHHII',16+len(req),20,0x301,family,0)+req,(0,0))
            done = False
            while not done:
                packet = sock.recv(1<<20)
                pos = 0
                while pos+16 <= len(packet):
                    size, kind, flags, seq, _ = struct.unpack_from('=IHHII',packet,pos)
                    if size < 16 or pos+size > len(packet) or seq != family or flags & 16:
                        raise ValueError('incomplete diagnostic dump')
                    row = packet[pos+16:pos+size]
                    pos += (size+3) & ~3
                    if kind == 3:
                        done = True
                    elif kind == 2:
                        raise OSError('socket diagnostics unavailable')
                    elif kind == 20:
                        entry = decode(row,detailed)
                        if entry:
                            data[entry[0]] = entry[1]
    return data


SYS=Path('/sys/fs/cgroup/system.slice')
PROFILE=Path('/etc/lastvn-direct-ws/profile.tsv')
WS=int(PROFILE.read_text().split('\t')[1]) if PROFILE.exists() else 19450
OWNERS={}
SNAP=Path('/run/lastvn-data/accounts.json')


def owners():
    OWNERS.clear()
    for unit,tag in [('lastvn-direct-ws','DIRECT'),('lastvn-ws','WS2'),('xray','MAIN'),('lastos-limits','GW')]:
        try:
            for pid in (SYS/(unit+'.service/cgroup.procs')).read_text().split():
                for fd in (Path('/proc')/pid/'fd').iterdir():
                    try:
                        match=re.fullmatch(r'socket:\[(\d+)\]',str(fd.readlink()))
                        if match:
                            OWNERS[int(match[1])]=tag
                    except OSError:
                        pass
        except OSError:
            pass


def usage():
    result={}
    for unit in ('lastos-resources','lastvn-data','lastvn-hq','lastos-de-split'):
        try:
            rows=(SYS/(unit+'.service/cpu.stat')).read_text().splitlines()
            result[unit]=int(dict(line.split() for line in rows)['usage_usec'])
        except (OSError,KeyError):
            pass
    try:
        result['snapshot']=SNAP.stat().st_mtime_ns
    except OSError:
        pass
    return result


def queue(dev):
    try:
        rows=json.loads(subprocess.check_output(['tc','-j','-s','qdisc','show','dev',dev],
                          stderr=subprocess.DEVNULL,timeout=1))
        root=next(r for r in rows if r.get('root'))
        return (root['kind'],int(root['backlog']),int(root['drops']))
    except (StopIteration,KeyError,ValueError,OSError,subprocess.SubprocessError):
        return ('?',None,None)


def main():
    print('PASSIVE 36s WS',WS,'all users; RTT=smoothed ms; q=KiB',flush=True)
    owners()
    prev=snapshot()
    before=usage()
    base=totals()
    queues={dev:queue(dev) for dev in ('net0','lo')}
    print('qdisc',*(dev+'='+q[0] for dev,q in queues.items()))
    print('sec  wsRTT  wsRTX/data  wsUnsent localRX  WANrtt  SYNwait  net0Q loQ  events')
    start=time.monotonic()
    nxt=start
    total=defaultdict(Counter)
    last_report=start
    win=Counter()
    events=set()
    count=0
    while time.monotonic()-start<36:
        nxt+=.5
        time.sleep(max(0,nxt-time.monotonic()))
        if count%4==0:
            owners()
        count+=1
        cur=snapshot()
        now=time.monotonic()
        current=usage()
        for u,v in current.items():
            delta=v-before.get(u,v)
            if u=='snapshot' and delta:
                events.add('SNAP')
            elif u!='snapshot' and delta>=1000:
                events.add(u.split('-')[-1]+'='+str(round(delta/1000))+'msCPU')
        before=current
        sample=Counter()
        for key,(rtt,rt,sent,unsent,rx,state) in cur.items():
            tag=key[0]
            prevrow=prev.get(key)
            if state==2:
                sample['syn']+=1
            if tag=='LOCAL':
                sample['local']+=rx
            if tag=='WS':
                sample['unsent']+=unsent
            if prevrow is None:
                continue
            dr=max(0,rt-prevrow[1])
            ds=max(0,sent-prevrow[2])
            total[tag]['rt']+=dr
            total[tag]['sent']+=ds
            if tag=='WS':
                win['rt']+=dr
                win['sent']+=ds
            if state==1 and (ds or dr or unsent or rtt!=prevrow[0]):
                field='ws' if tag=='WS' else 'localrtt' if tag=='LOCAL' else 'wan'
                win[field]=max(win[field],round(rtt/1000))
                total[tag]['peak']=max(total[tag]['peak'],round(rtt/1000))
        prev=cur
        for k,v in sample.items():
            win[k]=max(win[k],v)
        if now-last_report<.95 and now-start<36:
            continue
        backlogs=[]
        for dev,old in queues.items():
            q=queue(dev)
            if q[2] is not None and old[2] is not None and q[2]>old[2]:
                events.add(dev+'Drops='+str(q[2]-old[2]))
            queues[dev]=q
            backlogs.append(str(round(q[1]/1024)) if q[1] is not None else '?')
        print('%4.1f %5s %6d/%-7d %5d %7d %7s %6d %7s %4s' %
              (now-start,win['ws'] or '-',win['rt'],win['sent'],round(win['unsent']/1024),
               round(win['local']/1024),win['wan'] or '-',win['syn'],*backlogs),
              *sorted(events),flush=True)
        last_report=now
        events.clear()
        win.clear()
        if nxt<now-.5:
            nxt=now
    for tag,c in sorted(total.items()):
        print(tag,'peak_ms',c['peak'] or '-', 'retrans/data',c['rt'],'/',c['sent'])
    print('HOST timeouts retrans syn_retrans aborts',*(b-a for a,b in zip(base,totals())))


if __name__=='__main__':
    main()
