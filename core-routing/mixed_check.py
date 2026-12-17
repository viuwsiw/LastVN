"""One-minute DE report, aggregate counters only. No account IDs or endpoint logs."""
import json
from pathlib import Path
import time
from pathcheck import counters, service, run, GW, ROOT, policy, RU, WG
from portal_route import WEB_DIRECT, WEB_RULES
from de_dual import RACE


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


def route_summary(cfg):
    rules = cfg['routing']['rules']
    ru = next((i for i,r in enumerate(rules) if r.get('outboundTag')=='ru-v4'),len(rules))
    early = rules[:ru]
    exact = all(early.count(r)==1 for r in [*WEB_RULES, WEB_DIRECT])
    domains = {v for r in rules if r.get('outboundTag')=='ru-v4' for v in r.get('domain',())}
    direct = next((o for o in cfg['outbounds'] if o.get('tag')=='direct'),{})
    race = direct.get('streamSettings',{}).get('sockopt',{}).get('happyEyeballs',{})
    return dict(web_before_ru=exact and ru<len(rules), ru='domain:ru' in domains,
                rf='domain:xn--p1ai' in domains, ipv6_race=race==RACE)


def netdev():
    routes = json.loads(run('ip','-j','-4','route','show','default') or '[]')
    return next((r['dev'] for r in routes if r.get('dev')),None)


def linux_stats(dev):
    rows = [line.split() for line in Path('/proc/net/softnet_stat').read_text().splitlines()]
    stats = {key:sum(int(r[col],16) for r in rows) for col,key in
             ((1,'softnet_drop'),(2,'softnet_squeeze'))}
    if dev:
        for key in ('rx_dropped','tx_dropped','rx_errors','tx_errors'):
            path = Path('/sys/class/net')/dev/'statistics'/key
            if path.exists():
                stats['nic_'+key] = int(path.read_text())
    return stats


def snapshot(dev=None):
    data = counters()
    data.update(linux_stats(dev))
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
    dev = netdev()
    for path in (ROOT,GW):
        print(path.name,route_summary(json.loads(path.read_text())))
    for link in (dev,WG):
        if link:
            mtu = Path('/sys/class/net')/link/'mtu'
            qdisc = json.loads(run('tc','-j','qdisc','show','dev',link) or '[]')
            print(link,'MTU',mtu.read_text().strip() if mtu.exists() else '?',
                  'qdisc',sorted({r['kind'] for r in qdisc}))
    print('TCP',Path('/proc/sys/net/ipv4/tcp_congestion_control').read_text().strip(),flush=True)
    prev,_ = snapshot(dev)
    old = cpu()
    start = last = time.monotonic()
    for i in range(5,61,5):
        time.sleep(max(0,start+i-time.monotonic()))
        current,queued = snapshot(dev)
        new = cpu()
        now = time.monotonic()
        diff = {k:v-prev[k] for k,v in current.items() if k in prev and v>=prev[k]}
        wg = '/'.join(str(round(diff.pop(k)*8e-6/(now-last),3)) if k in diff else '?' for k in ('rx_bytes','tx_bytes'))
        ru = run('ss','-Hnt','state','established','dport = :11086')
        print(i, 'CPU/softirq',*load(old,new),'WG',wg,'RU_TCP',ru.count(RU),'fq_queued',queued,
              *(f'{k}={v}' for k,v in diff.items() if v or k=='fqDrops'),flush=True)
        prev,old,last = current,new,now
    print('Changed units',[u for u in units if service(u)!=baseline[u]])
    print('END_MIXED_CHECK')


if __name__=='__main__':
    main()
