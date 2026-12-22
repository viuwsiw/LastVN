"""One 25s stream, then four extra streams for the middle ten seconds."""
import json
import subprocess as sp
import time
from pathlib import Path
import hq

if [d['ifname'] for d in json.loads(sp.check_output(['ip','-j','link']))] != ['lo']:
    raise SystemExit('Run only in empty namespace')
sp.run(['ip','link','set','lo','up'],check=True)
ports = list(range(16100,16105))
hq.STATE = Path('/tmp/hq-join')
hq.STATE.mkdir(exist_ok=True)
cfg = dict(json.loads(Path(__file__).with_name('policy.json').read_text()),pool=96,pir=96,cir=4)
servers = []


def stream(p, duration):
    return sp.Popen(['iperf3','-c','127.0.0.1','-p',str(p),'-t',str(duration),'-J'],stdout=sp.PIPE)


try:
    hq.update(None,cfg,ports)
    for p in ports:
        servers.append(sp.Popen(['iperf3','-s','-p',str(p),'-B','127.0.0.1'],stdout=sp.DEVNULL))
    time.sleep(1)
    first = stream(ports[0],25)
    time.sleep(6)
    others = [stream(p,10) for p in ports[1:]]
    print('later', [round(json.loads(c.communicate(timeout=20)[0])['end']['sum_received']['bits_per_second']/1e6,2) for c in others])
    results = json.loads(first.communicate(timeout=20)[0])
    print('first sender Mbps by second', [round(i['sum']['bits_per_second']/1e6,1) for i in results['intervals']])
finally:
    for s in servers:
        s.terminate()
        s.wait(timeout=5)
    hq.clear()
