"""One uninterrupted, mixed-policy LastOS + HTB download with recovery controls."""
import json
import math
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT/'qos'), str(Path(__file__).resolve().parent)]
import hq
import meter

SMART = os.environ.get('SMART') == '1'
COMPARE = os.environ.get('COMPARE') == '1'
DURATION = 15 if COMPARE else 300 if SMART else 900


def observe_process(pid):
    prev = [0] * 16
    last = offset = ticks = 0
    seconds = []
    proc = Path('/proc')/str(pid)

    def report(elapsed, counts, samples):
        nonlocal last, offset, ticks
        dt = elapsed - last
        assert .5 <= dt <= 1.5, dt
        rates = [round((b-a)*8e-6/dt, 2) for a,b in zip(prev,counts)]
        prev[:] = counts
        last = elapsed
        seconds.append(rates)
        ticks += 1
        if ticks % 15:
            return
        end = len(samples)
        rtts = sorted(samples[offset:end])
        offset = end
        assert rtts, 'no responses'
        rss = int((proc/'status').read_text().split('VmRSS:')[1].split()[0])
        means = [round(sum(v)/len(v),2) for v in zip(*seconds)]
        print('SOAK', json.dumps(dict(sec=ticks, mbps=round(sum(means),2),
            min_sec_mbps=round(min(map(sum,seconds)),2), min_user_sec=min(map(min,seconds)),
            user_mbps=means, p95_ms=round(rtts[math.ceil(.95*len(rtts))-1],3),
            peak_ms=round(rtts[-1],3), rss_kib=rss, fds=len(list((proc/'fd').iterdir())),
            samples=len(rtts))),flush=True)
        seconds.clear()

    return report


def main():
    assert sys.argv[1:] == ['--paired'] and os.geteuid()==0
    assert os.readlink('/proc/self/ns/net') != os.readlink('/proc/1/ns/net')
    assert [r['ifname'] for r in json.loads(sp.check_output(['ip','-j','link']))] == ['lo']
    sp.run(['ip','link','set','lo','up'],check=True)
    with tempfile.TemporaryDirectory() as root, socket.create_server((meter.HOST,0)) as listener:
        listener.settimeout(4)
        hq.STATE = Path(root)
        cfg = json.loads((ROOT/'qos/policy.json').read_text())
        ports = list(range(16100,16116))
        cfg = hq.runtime(dict(cfg, scheduler='demand',flow_limit=32),ports,{})
        if SMART:
            import crowd
            cfg = crowd.policy(hq,ports)
        ticker = None
        try:
            hq.update(None, cfg, ports)
            if SMART:
                ticker = sp.Popen([sys.executable,'-IB',__file__,'tick'])
            with meter.worker(meter.forward,listener.getsockname()[1]) as pipe:
                assert pipe.recv() == ports
                states = []
                cases = [(16,DURATION)] if COMPARE else [(1,10),(16,DURATION),(1,10)]
                for count, duration in cases:
                    meter.SECONDS = duration
                    observe = observe_process(str(meter.rpc(pipe, 'pid'))) if count==16 else None
                    flows = int(os.environ.get('FLOWS',1)) if count==16 else 1
                    row = meter.trial(listener,ports,pipe,'relay_mixed',count,flows,'down',observe)
                    if count==16:
                        assert row['user_mbps'][13] < 2010
                    if COMPARE:
                        print('COMPARE',json.dumps(dict(row,baseline=int(os.environ['MIXED_BASELINE']))),flush=True)
                    if ticker:
                        assert ticker.poll() is None
                    state = meter.rpc(pipe,'state')
                    print('SOAK_STATE',json.dumps(state),flush=True)
                    assert not state['open']
                    states.append(state)
                assert states[0]['fds']==states[-1]['fds']
                pipe.send('stop')
        finally:
            if ticker:
                ticker.terminate()
                ticker.wait(timeout=5)
            hq.clear()
            assert hq.roots()[0]['kind']=='noqueue'
    print('SOAK_ACCOUNTING_OK')


if __name__ == '__main__':
    if sys.argv[1:] == ['tick']:
        import crowd
        assert os.readlink('/proc/self/ns/net') != os.readlink('/proc/1/ns/net')
        assert [x['ifname'] for x in json.loads(sp.check_output(['ip','-j','link']))] == ['lo']
        crowd.run_ticks(hq)
    else:
        main()
