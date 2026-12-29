"""Passive Linux TCP counters, suitable for 1, 6 or 24 hour observation.
No destinations, tokens, user names or packet contents. Prints CSV to stdout.
"""
import argparse
import csv
import os
from pathlib import Path
import sys
import time


FIELDS = ('Tcp:OutSegs', 'Tcp:RetransSegs', 'TcpExt:TCPMemoryPressures',
          'TcpExt:TCPMemoryPressuresChrono', 'TcpExt:TCPRcvQDrop',
          'TcpExt:TCPBacklogDrop', 'TcpExt:ListenDrops', 'TcpExt:TCPTimeouts')


def counters(proc):
    result = {}
    for name in ('snmp', 'netstat'):
        lines = (proc / 'net' / name).read_text().splitlines()
        for a,b in zip(lines[::2],lines[1::2],strict=True):
            keys, vals = a.split(), b.split()
            if keys[0] != vals[0]:
                raise ValueError('inconsistent protocol snapshot')
            if keys[0] in ('Tcp:', 'TcpExt:'):
                for k,v in zip(keys[1:],vals[1:],strict=True):
                    result[keys[0]+k] = int(v)
    return [result[f] for f in FIELDS]


def pages(proc):
    for line in (proc / 'net/sockstat').read_text().splitlines():
        if line.startswith('TCP:'):
            fields = line.split()
            return int(fields[fields.index('mem')+1])
    raise ValueError('missing TCP memory counter')


def watch(seconds, interval, device):
    proc = Path('/proc')
    scale = os.sysconf('SC_PAGE_SIZE') / 2**20
    stats = Path('/sys/class/net') / device / 'statistics'

    def snapshot():
        return (time.monotonic(),
                [int((stats / (k+'_bytes')).read_text()) for k in ('rx','tx')] + counters(proc))

    out = csv.writer(sys.stdout,lineterminator='\n')
    out.writerow(['utc','elapsed_s','rx_mbps','tx_mbps','tcp_sample_peak_mib',
                  'tcp_pressure_threshold_mib','available_mib', *FIELDS])
    start, prev = snapshot()
    last = start
    for target in range(interval,seconds+interval,interval):
        peak = pages(proc)
        stop = start + min(seconds,target)
        while time.monotonic() < stop:
            time.sleep(min(.2, max(0,stop-time.monotonic())))
            peak = max(peak,pages(proc))
        now, current = snapshot()
        delta = [b-a for a,b in zip(prev,current,strict=True)]
        if min(delta) < 0:
            raise SystemExit('counter reset, restart observation')
        threshold = int((proc/'sys/net/ipv4/tcp_mem').read_text().split()[1])
        available = int((proc/'meminfo').read_text().split('MemAvailable:')[1].split()[0])
        out.writerow([time.strftime('%FT%TZ',time.gmtime()), round(now-start,3),
                      *(round(v*8e-6/(now-last),2) for v in delta[:2]),
                      round(peak*scale,2),round(threshold*scale,2),available//1024,*delta[2:]])
        sys.stdout.flush()
        last,prev = now,current
        if now-start >= seconds:
            break


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--seconds',type=int,default=180)
    parser.add_argument('--interval',type=int,default=1)
    parser.add_argument('--device',default='net0')
    args = parser.parse_args()
    if not 1 <= args.interval <= args.seconds <= 86400:
        parser.error('expected 1 <= interval <= seconds <= 86400')
    if '/' in args.device or args.device in ('','.','..'):
        parser.error('invalid interface name')
    watch(args.seconds,args.interval,args.device)
