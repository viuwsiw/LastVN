"""Read-only DE Gaming counters. No client addresses, tokens, packet capture or traffic generation."""
import json
import os
from pathlib import Path
import re
import subprocess
import time


def run(*args):
    return subprocess.check_output(args, text=True, timeout=4)


def meter(port, pid):
    rows = run('ss', '-HtnipOe', 'dst', '127.0.0.1', 'dport', '=', ':' + str(port))
    sockets = {}
    for row in rows.splitlines():
        if f'pid={pid},' not in row:
            continue
        inode = re.search(r'\bino:(\d+)', row)
        count = re.search(r'\bbytes_received:(\d+)', row)
        if inode:
            sockets[inode[1]] = (int(count[1]) if count else None, int(row.split()[1]))
    return sockets


def queue(port):
    # LastVN HQ class for traffic from the meter to the tunnel.
    leaf = f'ab00:{0x101 + 2*(port-16100):x}'
    rows = json.loads(run('tc','-j','-s','class','show','dev','lo'))
    for row in rows:
        if row.get('handle',row.get('classid')) == leaf:
            return tuple(row.get(k) for k in ('bytes','drops'))
    return None, None


def udp(port):
    rows = Path('/proc/net/udp').read_text().splitlines()[1:]
    matches = [r.split() for r in rows if int(r.split()[1].split(':')[1],16)==port]
    if len(matches) != 1:
        raise SystemExit('Expected one Gaming IPv4 listener')
    row = matches[0]
    return row[9], int(row[-1]), int(row[4].split(':')[0],16)


def snapshot(port,pid,listener):
    sockets = meter(port,pid)
    total,drops = queue(port)
    inode,rxdrop,tx = udp(listener)
    ticks = Path(f'/proc/{pid}/stat').read_text().rsplit(')',1)[1].split()
    cpu = (int(ticks[11])+int(ticks[12]))/os.sysconf('SC_CLK_TCK')
    return time.monotonic(), sockets, total, drops, inode, rxdrop, tx, cpu


def diff(x,y,factor=1):
    return '-' if x is None or y is None or x<y else f'{(x-y)*factor:.2f}' if factor!=1 else str(x-y)


def main():
    name='mama_test'
    policy=json.loads(Path('/etc/lastos-limits.json').read_bytes())[name]
    port=policy['port']
    cfg=json.loads(Path('/run/lastvn-gaming/server.json').read_bytes())
    inbound=cfg['inbounds'][0]
    if not any(u['email']==name for u in inbound['settings']['clients']):
        raise SystemExit('Account missing from Gaming')
    pid=int(run('systemctl','show','-p','MainPID','--value','xray-lastvn-gaming.service'))
    print(name,port,'cap',policy.get('mbps') or 'none',inbound['streamSettings']['finalmask']['quicParams']['congestion'])
    print('sec  Gsocks  GameMbps  AllMbps  Qdrop  RxKiB  UDPdrop  TxKiB  CPU%',flush=True)
    start=time.monotonic()
    prev=snapshot(port,pid,inbound['port'])
    for i in range(1,26):
        time.sleep(max(0,start+i-time.monotonic()))
        cur=snapshot(port,pid,inbound['port'])
        if cur[4]!=prev[4]:
            raise SystemExit('Gaming listener changed')
        dt=cur[0]-prev[0]
        speed=8e-6/dt
        received=sum(max(0,v[0]-(prev[1].get(k,(0,0))[0] or 0)) for k,v in cur[1].items() if v[0] is not None)
        rate=f'{received*speed:.2f}' if any(v[0] is not None for v in cur[1].values()) else '-'
        backlog=sum(v[1] for v in cur[1].values())
        print(f'{i:3} {len(cur[1]):6} {rate:>9} {diff(cur[2],prev[2],speed):>8} '
              f'{diff(cur[3],prev[3]):>6} {backlog//1024:6} {diff(cur[5],prev[5]):>8} '
              f'{cur[6]//1024:6} {(cur[7]-prev[7])*100/dt:5.1f}',flush=True)
        prev=cur


if __name__=='__main__':
    main()
