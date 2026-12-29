"""Short-lived high-load attribution for DE. No endpoint or session logs."""
from collections import Counter, defaultdict
from pathlib import Path
import re
import subprocess
import time

# Only monitor infrastructure counters. Never write raw ss lines or socket IDs.
def snapshot():
    data = {}
    raw = subprocess.check_output(['ss','-HtinmOpe','state','established'],
                                  timeout=2,stderr=subprocess.DEVNULL,text=True)
    for line in raw.splitlines():
        p = re.search(r'users:\(\("(nginx|xray|haproxy|python3)",pid=(\d+)',line)
        inode = re.search(r'\bino:(\d+)',line)
        if not p or not inode:
            continue
        local = line.split()[2].startswith(('127.','[::1]:','[::ffff:127.'))
        key = (p[1],int(p[2]),'local' if local else 'network')
        row = dict((a,int(b)) for a,b in re.findall(
            r'\b(bytes_acked|bytes_received|bytes_retrans|rwnd_limited|sndbuf_limited|busy):(\d+)',line))
        mem = re.search(r'skmem:\(r(\d+),rb\d+.*?,w(\d+),',line)
        if mem:
            row.update(rx=int(mem[1]),tx=int(mem[2]))
        data[(key,inode[1])] = row
    return data


def aggregate(old,new):
    groups = defaultdict(Counter)
    for key,v in new.items():
        if key not in old:
            continue
        counts = groups[key[0]]
        for k in ('bytes_acked','bytes_received','bytes_retrans','rwnd_limited','sndbuf_limited','busy'):
            counts[k] += max(0,v.get(k,0)-old[key].get(k,0))
        for k in ('rx','tx'):
            counts[k] += v.get(k,0)
    for key,s in sorted(groups.items()):
        if s['bytes_received']+s['bytes_acked'] >= 1_000_000 or s['bytes_retrans']>=65536:
            yield (*key,*(round(s[x]/1e6,3) for x in ('bytes_acked','bytes_received','bytes_retrans','rx','tx')),
                   *(round(s[f]*100/max(1,s['busy']),1) for f in ('rwnd_limited','sndbuf_limited')))


def total():
    return sum(int((Path('/sys/class/net/net0/statistics')/f).read_text())
               for f in ('rx_bytes','tx_bytes'))


def watch(seconds=86400):
    print('utc,seconds,process,pid,scope,acked_MB,in_MB,retrans_MB,rx_queue_MB,tx_queue_MB,rwnd_pct,sndbuf_pct',flush=True)
    start = prev = time.monotonic()
    before = total()
    last = None
    while time.monotonic()-start < seconds:
        time.sleep(3)
        now,current = time.monotonic(),total()
        busy = 8e-6*(current-before)/(now-prev) >= 200
        before,prev = current,now
        if not busy and last is None:
            continue
        try:
            rows = snapshot()
        except (OSError,subprocess.SubprocessError,ValueError,IndexError):
            last = None
            continue
        if last is not None:
            for row in aggregate(last,rows):
                print(time.strftime('%FT%TZ',time.gmtime()),round(now-stamp,2),*row,sep=',',flush=True)
        last = rows if busy else None
        stamp = now


if __name__=='__main__':
    watch()