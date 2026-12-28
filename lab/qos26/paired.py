"""Alternating LastOS A/B under the actual loopback HTB tree. No WAN."""
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/'qos'),str(Path(__file__).resolve().parent)]
import hq
import meter


def counters():
    rows = json.loads(hq.tc('-s -j class show dev lo'))
    return {r['handle']:r.get('stats',r)['bytes'] for r in rows if r.get('kind',r.get('class'))=='htb'}


def main():
    assert sys.argv[1:] == ['--paired'] and os.geteuid()==0
    assert os.readlink('/proc/self/ns/net') != os.readlink('/proc/1/ns/net')
    assert [r['ifname'] for r in json.loads(sp.check_output(['ip','-j','link']))] == ['lo']
    sp.run(['ip','link','set','lo','up'],check=True)
    with tempfile.TemporaryDirectory() as root, socket.create_server((meter.HOST,0)) as listener:
        listener.settimeout(4)
        hq.STATE = Path(root)
        cfg = dict(json.loads((ROOT/'qos/policy.json').read_text()), cir=1)
        ports = list(range(16100,16116))
        if os.environ.get('CLASSIFIER') == 'grouped':
            cfg = hq.runtime(dict(cfg, scheduler='demand',flow_limit=int(os.environ.get('DEPTH','8'))),ports,{})
        try:
            hq.update(None, cfg, ports)
            with meter.worker(meter.forward,listener.getsockname()[1]) as pipe:
                assert pipe.recv() == ports
                for cycle in range(4):
                    order = ('fast','relay_fast')
                    for mode in order if cycle%2==0 else reversed(order):
                        for count, seconds in [(16,15),(1,5)]:
                            meter.SECONDS = seconds
                            before = counters()
                            result = meter.trial(listener,ports,pipe,mode,count,1,'down')
                            after = counters()
                            group = ports
                            active = [p for p in ports if after[f'ab00:{hq.leaf(p,1):x}'] >
                                      before[f'ab00:{hq.leaf(p,1):x}'] + 100000]
                            assert active == group[:count], active
                            state = meter.rpc(pipe,'state')
                            assert not state['open']
                            print('PAIR',json.dumps(dict(cycle=cycle,**result,**state)),flush=True)
                pipe.send('stop')
        finally:
            hq.clear()
            assert hq.roots()[0]['kind']=='noqueue'
    print('PAIRED_ACCOUNTING_OK')


if __name__ == '__main__':
    main()
