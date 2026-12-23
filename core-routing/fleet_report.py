"""Summarize the synthetic JSONL produced by fleet_lab.py."""
import json
import statistics as st
import sys


def summarize(run):
    rows=run['rows']
    calls=run['calls']
    seconds=run['seconds']
    if len(calls)!=6 or len(rows)!=(20 if run['window'] else 0):
        raise ValueError('incomplete run')
    if any(d['verified']>d['sent'] or not d['verified'] or
           (d['verified']!=d['sent'] and not d.get('interruptions')) for d in rows):
        raise ValueError('payload count')
    result={'interruptions':sum(len(d.get('interruptions',[])) for d in rows),
            'unconfirmed_blocks':sum(d['sent']-d['verified'] for d in rows),
            'window_KiB':32*run['window'],'media':'QUIC' if run['hybrid'] else 'WS',
            'seconds':seconds,'target':round(sum(d['target'] for d in rows),1),
            'mbps_each_way':round(sum(d['mbps'] for d in rows),1)}
    for service in ('telemost.yandex.ru','zoom.us'):
        group=[d for d in calls if d['domain']==service]
        values=[x for d in group for x in d['good_mbps']]
        total=seconds*300*len(group)
        missing=sum(d['missing'] for d in group)
        late=sum(d['late'] for d in group)
        if len(group)!=3 or len(values)!=3*seconds or round(sum(values)*125)+missing+late!=total:
            raise ValueError('media count')
        result[service]=dict(good=round(st.mean(values),3),
            above_2_pct=round(100*sum(v>=2 for v in values)/len(values),1),
            missing_pct=round(100*missing/total,2),late_pct=round(100*late/total,2),
            p95_median=round(st.median(d['p95_ms'] for d in group),1),
            jitter=round(st.mean(d['jitter_ms'] for d in group),2))
    return result


if __name__=='__main__':
    with open(sys.argv[1]) as f:
        for line in f:
            print(json.dumps(summarize(json.loads(line))))
