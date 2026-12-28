"""Check the per-subscriber target on Linux HTB with independent senders."""
import contextlib
import json
import os
from pathlib import Path
import statistics
import subprocess as sp
import sys
import tempfile
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
import load
from load import hq


def case(cfg, ports, prev, name, groups, duration=9):
    count = sum(g[0] for g in groups)
    windows = []
    with contextlib.ExitStack() as stack:
        jobs = []
        for n,target,flows,bidir in groups:
            jobs.extend(stack.enter_context(load.streams(ports[len(jobs):len(jobs)+n],
                                                         duration,target,flows,bidir)))
        start = time.monotonic()
        for i in range(duration):
            time.sleep(max(0,start+i+1-time.monotonic()))
            row = load.sample(ports,prev)
            hq.smart_tick(cfg,ports,prev,row)
            scale = .000008/(row['time']-prev['time'])
            values = []
            for p in ports[:count]:
                keys = [f'ab00:{hq.leaf(p,d):x}' for d in (0,1)]
                values.append(sum(row[k]-prev[k] for k in keys)*scale)
            if i>=2:
                windows.append(values)
            prev = row
        received = load.results(jobs)
    assert min(received)>0
    means = [round(statistics.mean(v),2) for v in zip(*windows)]
    print('SMART',json.dumps(dict(case=name,users=count,mbps=round(sum(means),1),
        low=min(means),high=max(means),median=statistics.median(means),
        user_mbps=means, min_sec=round(min(map(min,windows)),1),
        jain=round(sum(means)**2/(count*sum(x*x for x in means)),4),
        received=[round(x,2) for x in received],
        guarantees=[prev['account_rates'][p] for p in ports[:count]])),flush=True)
    return prev


def main():
    assert sys.argv[1:]==['smart'] and os.getuid()==0
    assert os.readlink('/proc/self/ns/net') != os.readlink('/proc/1/ns/net')
    assert [r['ifname'] for r in json.loads(sp.check_output(['ip','-j','link']))] == ['lo']
    sp.run(['ip','link','set','lo','up'],check=True)
    with tempfile.TemporaryDirectory() as folder, contextlib.ExitStack() as stack:
        hq.STATE = Path(folder)
        ports = load.PORTS[:32]
        cfg = hq.runtime(dict(load.BASE,scheduler='smart',target_mbps=2000,flow_limit=32,interval=1),ports,{})
        for p in ports:
            srv = sp.Popen(['iperf3','-s','-B',load.LO,'-p',str(p)],stdout=sp.DEVNULL)
            stack.callback(srv.wait,timeout=5)
            stack.callback(srv.terminate)
        time.sleep(.5)
        try:
            old = hq.update(None,cfg,ports)
            prev = load.sample(ports,{})
            for n in (1,8,11,12,13,16,24,32):
                prev = case(cfg,ports,prev,'heavy',[(n,3000,1,False)])
            for tag,groups in [('mixed',[(8,250,1,False),(8,3000,1,False)]),
                         ('light',[(20,10,1,False),(11,3000,1,False)]),
                         ('8flows',[(12,3000,8,False)]),
                         ('duplex',[(1,3000,1,True),(11,3000,1,False)]),
                         ('recovery',[(1,3000,1,False)])]:
                prev = case(cfg,ports,prev,tag,groups)
            old = hq.update(old,cfg,ports[:8])
            hq.update(old,cfg,[])
        finally:
            hq.clear()
            assert hq.roots()[0]['kind']=='noqueue'
    print('SMART_OK')


if __name__ == '__main__':
    main()
