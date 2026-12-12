"""Run only inside disposable network namespace. Loopback iperf models meter TCP."""
import json
import subprocess as sp
import time
from pathlib import Path
import hq


def test(ports, seconds, mode):
    clients = []
    for i, p in enumerate(ports):
        args = ['iperf3','-c','127.0.0.1','-p',str(p),'-t',str(seconds),'-O','3','-J']
        if mode == 'multi' and i == 0:
            args += ['-P','8']
        if mode == 'duplex':
            args += ['--bidir']
        clients.append(sp.Popen(args, stdout=sp.PIPE))
    if mode == 'duplex':
        import metrics
        prev, caps = {}, {}
        for _ in range(seconds//3):
            current = metrics.sample(hq.STATE,ports,prev,hq.tc,hq.leaf)
            metrics.balance(cfg,ports,prev,current,hq.leaf,hq.htb,caps)
            prev = current
            time.sleep(3)
    data = [json.loads(c.communicate(timeout=seconds+35)[0]) for c in clients]
    for key in ['sum_received'] + (['sum_received_bidir_reverse'] if mode=='duplex' else []):
        rates = [round(s['end'][key]['bits_per_second']/1e6,2) for s in data]
        target = 96 / len(ports) / (2 if mode=='duplex' else 1)
        error = max(abs(r/target-1) for r in rates)
        print(mode,key,rates,'max_error_pct',round(100*error,2),flush=True)


if __name__ == '__main__':
    if [dev['ifname'] for dev in json.loads(sp.check_output(['ip','-j','link']))] != ['lo'] or hq.roots()[0]['kind'] != 'noqueue':
        raise SystemExit('Requires empty netns')
    sp.run(['ip','link','set','lo','up'],check=True)
    hq.STATE = Path('/tmp/hq-smoke')
    hq.STATE.mkdir(exist_ok=True)
    cfg = json.loads(Path(__file__).with_name('policy.json').read_text())
    ports = list(range(16100,16108))
    servers = []
    try:
        old = hq.update(None,cfg,ports)
        print('production classes',len(json.loads(hq.tc('-j class show dev lo'))),flush=True)
        cfg = dict(cfg,pool=96,cir=4,pir=96)
        old = hq.update(old,cfg,ports[:5])
        old = hq.update(old,cfg,ports)
        for p in ports:
            servers.append(sp.Popen(['iperf3','-s','-B','127.0.0.1','-p',str(p)],stdout=sp.DEVNULL))
        time.sleep(1)
        for n in (1,5,8):
            test(ports[:n],10,'tcp')
        test(ports[:5],15,'multi')
        time.sleep(2)
        test(ports[:5],30,'duplex')
    finally:
        for s in servers:
            s.terminate()
            s.wait(timeout=5)
        hq.clear()
        print(hq.roots())
