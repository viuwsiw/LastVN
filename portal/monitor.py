"""Collected by lastvn-data. Never export peer addresses or account secrets."""
import json
import re
import time
from pathlib import Path

STATS = Path('/run/lastvn-data/stats.json')
PROM = Path('/run/lastvn-hq/lastvn.prom')
previous = {}


def qos(text, now):
    stamp = re.search(r'^lastvn_sample_timestamp_seconds (\d+)$', text, re.M)
    if not stamp or not 0 <= now-int(stamp[1]) <= 20:
        return {}
    counts = re.findall(r'^lastvn_connections\{port="(\d+)"\} (\d+)$', text, re.M)
    rates = re.findall(r'^lastvn_bps\{port="(\d+)",direction="(upload|download)"\} ([\d.]+)$', text, re.M)
    ports = {p: int(n) for p,n in counts}
    if not ports:
        return {}
    result = dict(connections=sum(ports.values()), connected=sum(n>0 for n in ports.values()))
    if {(p,d) for p,d,_ in rates} == {(p,d) for p in ports for d in ('upload','download')}:
        result['active'] = len({p for p,_,v in rates if float(v)>0})
    return result


def read_host():
    global previous
    t = time.monotonic()
    ticks = list(map(int,Path('/proc/stat').read_text().splitlines()[0].split()[1:9]))
    total, idle = sum(ticks), sum(ticks[3:5])
    mem = dict(re.findall(r'^(MemTotal|MemAvailable):\s+(\d+)',Path('/proc/meminfo').read_text(),re.M))
    data = dict(ram=round(100*(1-int(mem['MemAvailable'])/int(mem['MemTotal'])),1))
    if previous and total>previous['total']:
        data['cpu'] = round(100*(1-(idle-previous['idle'])/(total-previous['total'])),1)
    current = dict(t=t,total=total,idle=idle)
    routes = [line.split() for line in Path('/proc/net/route').read_text().splitlines()[1:]]
    paths = [(int(r[6]),r[0]) for r in routes if r[1]==r[7]=='00000000' and int(r[3],16)&1]
    if paths:
        dev = min(paths)[1]
        for line in Path('/proc/net/dev').read_text().splitlines():
            name,_,fields = line.partition(':')
            if name.strip()!=dev:
                continue
            current['dev'] = dev
            for key,idx in [('rx',0),('tx',8)]:
                current[key] = int(fields.split()[idx])
                if previous.get('dev')==dev and current[key]>=previous[key] and 0<t-previous['t']<15:
                    data[key] = round((current[key]-previous[key])*8e-6/(t-previous['t']),2)
    previous = current
    return data


def publish():
    result = dict(stamp=int(time.time()))
    for source in (read_host, lambda:qos(PROM.read_text(),time.time()),
                   lambda:{k:v for k,v in json.loads(Path('/etc/lastvn-hq.json').read_text()).items()
                           if k in ('link','pool') and type(v)==int and v>0}):
        try:
            result.update(source())
        except Exception as exc:
            print('Monitor source unavailable',type(exc).__name__,flush=True)
    tmp = STATS.with_suffix('.tmp')
    tmp.write_text(json.dumps(result))
    tmp.chmod(0o640)
    tmp.replace(STATS)


def report(accounts, health):
    result = dict(nodes=health,total=sum(bool(x['token']) for x in accounts.values()),
                  enabled=sum(bool(x['active']) for x in accounts.values()))
    try:
        stats = json.loads(STATS.read_text())
        if 0<=time.time()-stats['stamp']<15:
            result.update(stats)
    except (OSError,ValueError,KeyError):
        pass
    return result
