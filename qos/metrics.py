"""Write a local Prometheus textfile. No account names or addresses."""
import json
import subprocess
import time
from pathlib import Path


def sample(state, ports, prev, tc, leaf):
    now = time.monotonic()
    elapsed = now - prev.get('time', now)
    data = {'time': now}
    lines = []
    active = set()
    rows = json.loads(tc('-s -j class show dev lo'))
    classes = {row['handle']:row.get('stats',row) for row in rows if row.get('class',row.get('kind'))=='htb'}
    sockets = subprocess.check_output(['ss','-Hnt','state','established'],text=True,timeout=4)
    local = [line.split()[2] for line in sockets.splitlines() if len(line.split()) >= 4]
    for port in ports:
        count = local.count(f'127.0.0.1:{port}')
        lines.append(f'lastvn_connections{{port="{port}"}} {count}')
        for d, direction in enumerate(('upload','download')):
            key = f'ab00:{leaf(port,d):x}'
            row = classes[key]
            labels = f'{{port="{port}",direction="{direction}"}}'
            for name in ('bytes','packets','drops','overlimits','backlog','qlen'):
                if name in row:
                    lines.append(f'lastvn_{name}{labels} {row[name]}')
            data[key] = row['bytes']
            if elapsed and key in prev:
                delta = max(0, data[key]-prev[key])
                if delta:
                    active.add(port)
                lines.append(f'lastvn_bps{labels} {8*delta/elapsed:.1f}')
                lines.append(f'lastvn_pps{labels} {max(0,row["packets"]-prev[key+"p"])/elapsed:.1f}')
            data[key+'p'] = row['packets']
    lines.append(f'lastvn_active_users {len(active)}')
    lines.append(f'lastvn_sample_timestamp_seconds {int(time.time())}')
    tmp = state/'metrics.tmp'
    tmp.write_text('\n'.join(lines)+'\n')
    tmp.replace(state/'lastvn.prom')
    return data


def balance(cfg, ports, prev, data, leaf, htb, ceilings):
    """Bound excess when both branches fill. Relax immediately on spare capacity."""
    dt = data['time']-prev.get('time',data['time'])
    if dt <= 0 or not cfg['shared']:
        return
    rates = [{}, {}]
    for p in ports:
        for d in (0,1):
            k = f'ab00:{leaf(p,d):x}'
            rates[d][p] = max(0, data[k]-prev.get(k,data[k]))*8e-6/dt
    busy = min(sum(r.values()) for r in rates) > cfg['pool']*.40
    for d, group in enumerate(rates):
        # Exclude ACK-only and light flows. Never lower their configured peak.
        heavy = {p for p,v in group.items() if v >= cfg['cir']*.75}
        spare = cfg['pool']/2-sum(v for p,v in group.items() if p not in heavy)
        bound = max(cfg['cir'],round(1.035*spare/max(1,len(heavy))))
        for p in ports:
            m = leaf(p,d)
            peak = cfg['pir']
            new = min(peak,bound) if busy and p in heavy else peak
            old = ceilings.get(m,peak)
            if new != old and (new == peak or abs(old-new) > .02*old):
                htb(str(2+d),m,cfg['cir'],new,'change')
                ceilings[m] = new
