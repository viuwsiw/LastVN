"""Read-only, anonymous TCP sampling. Press Enter to mark a refresh or lag."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
import os
import select
import sys
import time
from tcp_watch import snapshot, totals
from fair_patch import patch


def owners():
    found = {}
    for folder in Path('/proc').glob('[0-9]*'):
        try:
            name = (folder/'comm').read_text().strip()
            if name not in ('xray','haproxy','nginx'):
                continue
            for fd in (folder/'fd').iterdir():
                try:
                    link = os.readlink(fd)
                    if link.startswith('socket:['):
                        found[int(link[8:-1])] = name
                except (ValueError,OSError):
                    continue
        except OSError:
            continue
    return found


def update(old, new, tasks, labels, bins):
    for key,(route,inode,state,rto,tx,sent,repeated) in new.items():
        name = tasks.get(inode,labels.get(key,'?'))
        labels[key] = name
        prior = old.get(key)
        values = (rto,tx,sent,repeated)
        baseline = prior[3:] if prior else (0,0,0,0)
        diff = [max(0,x-y) if x is not None and y is not None else 0 for x,y in zip(values,baseline)]
        keyname = name+'/'+route
        if state in (2,3):
            keyname += '/SYN'
        if any(diff):
            bins[keyname].update(dict(zip(('timeouts','retrans','sent','repeat'),diff)))
    for key in old.keys()-new.keys():
        labels.pop(key,None)


def summary(bins):
    for name,v in sorted(bins.items(),key=lambda item:-item[1]['retrans']):
        if v['timeouts'] or v['retrans'] or v['repeat'] or v['sent'] >= 65536:
            ratio = f"{100*v['repeat']/v['sent']:.2f}%" if v['sent'] else '-'
            print(name,v['timeouts'],v['retrans'],v['sent'],v['repeat'],ratio)


def audit():
    path = Path('/usr/local/sbin/lastos-limits')
    if not path.exists():
        return
    try:
        src = path.read_text()
        print('FAIR', 'candidate' if patch(src)!=src else 'already set')
    except (SyntaxError,OSError,ValueError) as exc:
        reason = str(exc)
        print('FAIR',reason if reason.startswith(('Unexpected ','Duplex update','Multiline read')) else type(exc).__name__)


def main(seconds=60):
    audit()
    prev = totals()
    old = snapshot(True)
    labels = {}
    bins = defaultdict(Counter)
    stamp = lambda: datetime.now(timezone.utc).strftime('%H:%M:%S.%f')[:-3]
    print('START UTC',stamp(),'Enter = mark | host RTO / retrans / SYN-retrans / aborts | top by retrans',flush=True)
    start = time.monotonic()
    interactive = sys.stdin.isatty()
    marks = []
    interval = defaultdict(Counter)
    for i in range(1,seconds*2+1):
        end = start+i/2
        while end>time.monotonic():
            wait = max(0,end-time.monotonic())
            if not interactive:
                time.sleep(wait)
            elif select.select([sys.stdin],[],[],wait)[0]:
                interactive = bool(sys.stdin.readline())
                if interactive:
                    marks.append(stamp())
                    print('MARK',marks[-1],round(time.monotonic()-start,1),flush=True)
        try:
            new = snapshot(True)
        except (OSError,ValueError):
            print('SAMPLE_GAP',stamp())
        else:
            update(old,new,owners(),labels,interval)
            old = new
        if i%4==0:
            current = totals()
            top = Counter()
            for name,v in interval.items():
                bins[name].update(v)
                if v['retrans']:
                    top[name]=v['retrans']
            print(stamp(),*(a-b for a,b in zip(current,prev)),
                  *(f'{name}={n}' for name,n in top.most_common(2)),flush=True)
            interval.clear()
            prev = current
    print('sampled group RTO retrans sent_B retrans_B repeat_share')
    summary(bins)
    print('MARKS UTC',*marks)
    print('END_FEED')


if __name__=='__main__':
    try:
        main()
    except (OSError,ValueError):
        sys.exit('TCP socket diagnostics unavailable')
