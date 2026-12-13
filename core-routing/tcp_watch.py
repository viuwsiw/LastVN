"""Read-only Linux TCP timeout sampling. Report only anonymous aggregates."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
from ipaddress import ip_address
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


LISTENERS = {80,443,2443,19443,19444,19445,19450,29443}


def group(peer, local_port, remote_port):
    peer = getattr(peer, 'ipv4_mapped', None) or peer
    if peer.is_loopback:
        return 'local'
    if str(peer) == 'fd42:4c56:72::1':
        return 'RU-link'
    if str(peer) == '2a14:a084:20ad::2' and remote_port == 19450:
        return 'RU-WSS'
    family = str(peer.version)
    if local_port in LISTENERS:
        return f'in{local_port}-v{family}'
    if remote_port == 443:
        return 'out443-v'+family
    return 'other-v'+family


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
            peer = ip_address(row[24:28 if row[0]==socket.AF_INET else 40])
            cookie = row[44:52]
            retrans, = struct.unpack_from('=I',info,100)
            rto = struct.unpack_from('=H',info,240)[0] if len(info)>=242 else None
            if detailed:
                inode, = struct.unpack_from("=I",row,68)
                sent, repeated = struct.unpack_from("=QQ",info,200) if len(info)>=216 else (None,None)
                return cookie, (group(peer,src,dst),inode,row[1],rto,retrans,sent,repeated)
            return cookie, (group(peer,src,dst),rto,retrans)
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


def ss_snapshot():
    data = {}
    rows = subprocess.check_output(['ss','-HntieO'],text=True,timeout=3,stderr=subprocess.DEVNULL)
    for row in rows.splitlines():
        fields = row.split()
        cookie = re.search(r'\bsk:([a-fA-F0-9]+)',row)
        if not cookie or len(fields)<5:
            continue
        remote,port = fields[4].rsplit(':',1)
        try:
            addr = ip_address(remote.strip('[]').split('%')[0])
            label = group(addr,int(fields[3].rsplit(':',1)[1]),int(port))
        except ValueError:
            continue
        value = re.search(r'\bretrans:\d+/(\d+)',row)
        data[cookie[1]] = (label,None,int(value[1]) if value else 0)
    return data


def accumulate(previous, current, counts):
    for key,(label,rto,retx) in current.items():
        _,old,oldtx = previous.get(key,(label,0,0))
        if rto is not None and old is not None:
            delta = (rto-old) % 65536
            if delta:
                counts[label][key] += delta
        elif retx > oldtx:
            counts[label][key] += retx-oldtx


def report(seconds=60):
    prev = totals()
    before = prev
    try:
        read = snapshot
        last = read()
    except (OSError,ValueError):
        read = ss_snapshot
        try:
            last = read()
        except (OSError,ValueError,subprocess.SubprocessError):
            last = None
    fallback = read is ss_snapshot or any(r[1] is None for r in (last or {}).values())
    start = time.monotonic()
    hits = defaultdict(Counter)
    overall = defaultdict(Counter)
    print('START UTC | timeouts retrans SYN-retrans aborts | group=events/sockets/max-per-socket',flush=True)
    for i in range(1,seconds+1):
        time.sleep(max(0,start+i-time.monotonic()))
        if last is not None:
            try:
                now = read()
                fallback |= any(r[1] is None for r in now.values())
                accumulate(last,now,hits)
                last = now
            except (OSError,ValueError,subprocess.SubprocessError):
                last = None
        if i%5:
            continue
        current = totals()
        mode = 'no-socket-data' if last is None else ('retrans-only' if fallback else 'RTO')
        print(datetime.now(timezone.utc).strftime('%H:%M:%S'),*(a-b for a,b in zip(current,prev)), mode,
              *(f'{k}={sum(v.values())}/{len(v)}/{max(v.values())}' for k,v in sorted(hits.items())),flush=True)
        for k,v in hits.items():
            overall[k].update(v)
        hits.clear()
        prev = current
    print('TOTAL',*(a-b for a,b in zip(prev,before)))
    for k,v in sorted(overall.items()):
        print(k,'events',sum(v.values()),'sockets',len(v),'max',max(v.values()))
    print('END_TCP_CHECK')


if __name__ == '__main__':
    report()
