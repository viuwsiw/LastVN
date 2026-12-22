"""Write a local Prometheus textfile. No account names or addresses."""
import json
from governor import connections
import time


def sample(state, ports, prev, tc, leaf, worker=None):
    now = time.monotonic()
    elapsed = now - prev.get('time', now)
    data = {'time': now}
    lines = []
    active = set()
    rows = json.loads(tc('-s -j class show dev lo'))
    classes = {row['handle']:row.get('stats',row) for row in rows if row.get('class',row.get('kind'))=='htb'}
    counts = worker.counts(now) if worker else connections()
    if worker and worker.last_signal is not None and 0<=now-worker.last_signal<=12:
        lines.append(f'lastvn_governor_level {worker.policy.level}')
    drops = queue = 0
    for port in ports:
        if counts is not None:
            count = counts[f'127.0.0.1:{port}']
            lines.append(f'lastvn_connections{{port="{port}"}} {count}')
        for d, direction in enumerate(('upload','download')):
            key = f'ab00:{leaf(port,d):x}'
            row = classes[key]
            drops += row.get('drops',0)
            queue = max(queue,row.get('qlen',0))
            labels = f'{{port="{port}",direction="{direction}"}}'
            for name in ('bytes','packets','drops','overlimits','backlog','qlen'):
                if name in row:
                    lines.append(f'lastvn_{name}{labels} {row[name]}')
            data[key] = row['bytes']
            data[key+'q'] = row.get('backlog',0)
            if elapsed and key in prev:
                delta = max(0, data[key]-prev[key])
                if delta:
                    active.add(port)
                if delta and data[key+'q']:
                    # Backlog / observed service rate is an estimate, not RTT.
                    ms = 1000*elapsed*data[key+'q']/delta
                    lines.append(f'lastvn_queue_estimate_ms{labels} {ms:.3f}')
                lines.append(f'lastvn_bps{labels} {8*delta/elapsed:.1f}')
                lines.append(f'lastvn_pps{labels} {max(0,row["packets"]-prev[key+"p"])/elapsed:.1f}')
            data[key+'p'] = row['packets']
    data['drops'] = drops
    if worker:
        worker.network = (now, 85 if drops>prev.get('drops',drops) else 65 if queue>=64 else 0)
    lines.append(f'lastvn_active_users {len(active)}')
    lines.append(f'lastvn_sample_timestamp_seconds {int(time.time())}')
    tmp = state/'metrics.tmp'
    tmp.write_text('\n'.join(lines)+'\n')
    tmp.replace(state/'lastvn.prom')
    return data


def share(group, budget, cir, queued):
    """Redistribute unused shares without counting idle accounts as demand."""
    pending = {p for p,v in group.items() if v >= cir * .75 or p in queued}
    budget -= sum(v for p,v in group.items() if p not in pending)
    while pending:
        fair = max(cir,budget/len(pending))
        light = {p for p in pending if p not in queued and group[p] < fair*.90}
        if not light:
            return pending, fair
        budget -= sum(group[p] for p in light)
        pending -= light
    return set(), cir


def balance(cfg, ports, prev, data, leaf, htb, ceilings):
    dt = data['time']-prev.get('time',data['time'])
    if dt <= 0 or not cfg['shared']:
        return
    rates = [{}, {}]
    delays = [{}, {}]
    active = set()
    for p in ports:
        for d in (0,1):
            k = f'ab00:{leaf(p,d):x}'
            rate = max(0,data[k]-prev.get(k,data[k]))*8e-6/dt
            rates[d][p] = rate
            if rate >= 1:
                active.add(p)
                delays[d][p] = data.get(k+'q',0)*.008/rate
    pool = cfg['pool']
    load = [sum(r.values()) for r in rates]
    # Enter under sustained queueing or high utilisation. Keep small bursts free.
    target_ms = max(4,12-len(active))
    queued = [{p for p,ms in row.items() if ms>=target_ms} for row in delays]
    pressure = any(queued) or data.get('drops',0)>prev.get('drops',0)
    streak = prev.get('pressure',0)+1 if pressure else 0
    data['pressure'] = streak
    limited = any(v<cfg['pir'] for v in ceilings.values())
    busy = sum(load) >= pool*(.85 if limited else .92)
    congested = streak>=2 and sum(load)>=pool*.70
    for d, group in enumerate(rates):
        # Both directions can borrow from a quiet peer. Reserve headroom only
        # while backlog persists. Never reduce a class below its agreed CIR.
        budget = max(pool/2,pool-load[1-d])
        if min(load) >= pool*.48:
            budget = pool/2
        heavy, fair = share(group,budget,cfg['cir'],queued[d])
        bound = max(cfg['cir'],round(fair*(.97 if congested else 1.035)))
        for p in ports:
            m = leaf(p,d)
            peak = cfg['pir']
            new = min(peak,bound) if (busy or congested) and p in heavy else peak
            old = ceilings.get(m,peak)
            if new != old and (new == peak or abs(old-new) > .02*old):
                htb(str(2+d),m,cfg['cir'],new,'change')
                ceilings[m] = new
