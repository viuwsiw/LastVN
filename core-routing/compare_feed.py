"""Read-only comparison of transport counters. No endpoints or credentials printed."""
import ast
from collections import Counter, defaultdict
import json
from pathlib import Path
import subprocess
import time
from tcp_watch import LISTENERS
from fair_patch import method
from feed_check import snapshot, owners, update, totals, summary


def listeners():
    result = set()
    rows = subprocess.check_output(['ss','-Hlnpt'],text=True,timeout=4)
    for row in rows.splitlines():
        if '"nginx"' in row:
            port = row.split()[3].rsplit(':',1)[-1]
            if port.isdecimal():
                result.add(int(port))
    return sorted(result)


def size_info(src):
    _,fn = method(src)
    read, = [n for n in ast.walk(fn) if isinstance(n,ast.Call) and ast.unparse(n.func)=='reader.read']
    expr, = read.args
    numbers = sorted({n.value for n in ast.walk(expr) if isinstance(n,ast.Constant)
                      and type(n.value) is int and 0<=n.value<=1000000000})
    return type(expr).__name__,numbers[:6]


def audit():
    try:
        ports = listeners()
        LISTENERS.update(ports)
        cfg = json.loads(Path('/etc/lastos-transports.json').read_text())
        print('WS/gRPC',int(cfg['tls_port']),'TCP',int(cfg['raw_port']),'nginx',ports)
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):
        print('PORT_MAP_UNAVAILABLE')
    try:
        print('FAIR read',*size_info(Path('/usr/local/sbin/lastos-limits').read_text()))
    except (OSError,ValueError,SyntaxError):
        print('READ_SHAPE_UNAVAILABLE')


def sample(seconds=30):
    old = snapshot(True)
    labels = {}
    bins = defaultdict(Counter)
    before = totals()
    start = time.monotonic()
    gaps = 0
    for i in range(1,2*seconds+1):
        time.sleep(max(0,start+i/2-time.monotonic()))
        try:
            new = snapshot(True)
        except (OSError,ValueError):
            gaps += 1
            continue
        update(old,new,owners(),labels,bins)
        old = new
    print('Host RTO/retrans/SYN/abort',*(a-b for a,b in zip(totals(),before)),'gaps',gaps)
    print('Process/path RTO retrans sent_B retrans_B repeat_share')
    summary(bins)


if __name__=='__main__':
    audit()
    try:
        for phase in ('A current profile','B DE TCP + Reality'):
            input(phase+' - press Enter when connected: ')
            print('START 30s',flush=True)
            sample()
        print('END_COMPARE')
    except (OSError,ValueError):
        raise SystemExit('Socket counters unavailable')
