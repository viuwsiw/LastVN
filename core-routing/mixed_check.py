"""One-minute DE report, aggregate counters only. No account IDs or endpoint logs."""
import json
from pathlib import Path
import time
from pathcheck import counters, service, run, GW, policy, RU


def cpu():
    result = {}
    for line in Path('/proc/stat').read_text().splitlines():
        fields = line.split()
        if fields and fields[0].startswith('cpu') and fields[0]!='cpu':
            v = list(map(int,fields[1:9]))
            result[fields[0]] = (sum(v),v[3]+v[4],v[6])
    return result


def load(before,after):
    busy,soft = [],[]
    for name in before.keys() & after.keys():
        total,idle,irq = (a-b for a,b in zip(after[name],before[name]))
        if total:
            busy.append(round(100*(total-idle)/total))
            soft.append(round(100*irq/total))
    return max(busy,default='?'),max(soft,default='?')


def snapshot():
    data = counters()
    rows = json.loads(run('tc','-s','-j','qdisc','show','dev','lo') or '[]')
    leaves = [r.get('stats',r) for r in rows if r.get('kind')=='fq' and r.get('parent','').startswith('ab00:')]
    if leaves:
        data['fqDrops'] = sum(r['drops'] for r in leaves)
    return data, sum(r.get('qlen',0) for r in leaves) if leaves else '?'


def main():
    units = ['lastvn-hq','lastos-limits','xray','lastvn-front','lastvn-ru6-ws']
    baseline = {u:service(u) for u in units}
    limits = json.loads(Path('/etc/lastos-limits.json').read_text())
    print('DE',policy(json.loads(GW.read_text())), 'cores',len(cpu()),
          'active caps',sum(bool(v.get('mbps')) and not v.get('blocked') for v in limits.values()))
    print('Inactive', [u for u in units if baseline[u][0]!='active'])
    print('60s START video + RU now. CPU/softirq = max per core %. WG = RX/TX Mbps.',flush=True)
    prev,_ = snapshot()
    old = cpu()
    start = last = time.monotonic()
    for i in range(5,61,5):
        time.sleep(max(0,start+i-time.monotonic()))
        current,queued = snapshot()
        new = cpu()
        now = time.monotonic()
        diff = {k:v-prev[k] for k,v in current.items() if k in prev}
        wg = '/'.join(str(round(diff.pop(k)*8e-6/(now-last),3)) if k in diff else '?' for k in ('rx_bytes','tx_bytes'))
        ru = run('ss','-Hnt','state','established','dport = :11086')
        print(i, 'CPU/softirq',*load(old,new),'WG',wg,'RU_TCP',ru.count(RU),'fq_queued',queued,
              *(f'{k}={v}' for k,v in diff.items() if v or k=='fqDrops'),flush=True)
        prev,old,last = current,new,now
    print('Changed units',[u for u in units if service(u)!=baseline[u]])
    print('END_MIXED_CHECK')


if __name__=='__main__':
    main()
