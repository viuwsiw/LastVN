"""One minute of anonymous DE host counters. No connection addresses in the report."""
from pathcheck import run, service, counters, GW, ROOT
import json
import time


def count(family):
    return len(run('ss','-Hnt',family,'state','established','dport = :443').splitlines())


def observe():
    units=['xray','lastos-limits','lastvn-front','lastvn-hq','lastvn-ru6-ws','nginx']
    baseline={unit:service(unit) for unit in units}
    for path in (ROOT,GW):
        direct,=[o for o in json.loads(path.read_bytes())['outbounds'] if o.get('tag')=='direct']
        opts=direct.get('streamSettings',{}).get('sockopt',{})
        print(path.name,opts.get('domainStrategy',direct.get('settings',{}).get('targetStrategy','default')),
              'race_ms',opts.get('happyEyeballs',{}).get('tryDelayMs',0))
    print('DE 60s · Play YouTube now · server totals',flush=True)
    prev=counters()
    start=time.monotonic()
    for elapsed in range(5,61,5):
        time.sleep(max(0,start+elapsed-time.monotonic()))
        new=counters()
        diff={k:new[k]-prev[k] for k in ('RetransSegs','TCPTimeouts','ListenDrops','RcvbufErrors','SndbufErrors','rx_dropped','tx_dropped') if k in new and k in prev}
        print(time.strftime('%H:%M:%S UTC',time.gmtime()),'TCP443 v4/v6',count('-4'),count('-6'),
              *(f'{k}={v}' for k,v in diff.items() if v),flush=True)
        prev=new
    print('Changed or inactive:',[u for u in units if baseline[u]!=service(u) or baseline[u][0]!='active'])
    print('END_TV_CHECK')


if __name__=='__main__':
    observe()
