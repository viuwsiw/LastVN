"""Summarize synthetic per-user results. No credentials or system changes."""
import csv
from collections import defaultdict
import json
from pathlib import Path
from statistics import median

DATA = Path(__file__).resolve().parents[2] / 'docs/qos26'


def table(name):
    with (DATA / (name+'.csv')).open(encoding='utf-8', newline='') as f:
        for r in csv.DictReader(f):
            if None in r or None in r.values():
                raise ValueError(f'Bad CSV in {name}')
            if 'user_mbps' in r:
                r['rates'] = json.loads(r['user_mbps'])
                n = int(r.get('users',16))
                if not n == len(r['rates']) or min(r['rates']) <= 0:
                    raise ValueError('Missing subscriber throughput')
                # Windows saved per flow use rounded values before regrouping.
                tolerance = .1+.01*n*int(r.get('flows_per_user') or (4 if name=='soak' else 1))
                if abs(sum(r['rates'])-float(r['mbps'])) > tolerance:
                    raise ValueError('Rate total mismatch')
            yield r


def group(file):
    groups = defaultdict(list)
    for r in table(file):
        groups[r['variant']].append(r)
    return groups


def summarize():
    print('HTB. Active accounts, minimum/median/total Mbit/s')
    for r in group('smart')['max-min']:
        if r['case']=='heavy':
            print(r['users'],r['low'],round(float(r['median']),2),r['mbps'])
    print('Mixed runs. First vs last four valid windows, worst 15s account, p95 range and FD range')
    for variant,rows in group('soak').items():
        ticks = [int(r['sec']) for r in rows]
        if ticks != list(range(ticks[0],ticks[-1]+1,15)) or ticks[0] not in (15,30):
            raise ValueError('Missing soak window')
        speed = [float(r['mbps']) for r in rows]
        low = min(min(r['rates']) for r in rows)
        tail = [float(r['p95_ms']) for r in rows]
        fds = [int(r['fds']) for r in rows]
        print(variant,ticks[-1],round(median(speed[:4]),2),round(median(speed[-4:]),2),
              low,min(tail),max(tail),min(fds),max(fds))
    print('Mixed A/B. Streams per account, baseline, total, typical, capped, quota, p95')
    for r in table('mixed-final'):
        print(r['flows_per_user'],r['baseline'],r['mbps'],median(r['rates'][:13]),
              r['rates'][13],r['rates'][14:],r['p95_ms'])
    print('WebSocket. Users, flows/user, buffer MiB, slowest/fastest subscriber and total')
    for r in table('windows-fixed'):
        print(r['users'],r['streams'],r['buffer_mib'],min(r['rates']),max(r['rates']),r['mbps'])
    for f in DATA.glob('*.csv'):
        if not list(table(f.stem)):
            raise ValueError(f'Empty CSV {f.name}')


if __name__ == '__main__':
    summarize()
