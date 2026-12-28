"""Interleave baseline and candidate queues on the same isolated Ubuntu kernel."""
import contextlib
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
import load

hq = load.hq


def main():
    assert os.geteuid()==0 and os.readlink('/proc/self/ns/net') != os.readlink('/proc/1/ns/net')
    assert [r['ifname'] for r in json.loads(sp.check_output(['ip','-j','link']))] == ['lo']
    sp.run(['ip','link','set','lo','up'],check=True)
    ports = load.PORTS[:16]
    cfg = hq.runtime(dict(load.BASE, scheduler='demand'),ports,{})
    # Two replicated high-rate trials. Preserve the same aggregate cap and
    # per-account quantum. Only the number of packets per flow varies.
    with tempfile.TemporaryDirectory() as folder, contextlib.ExitStack() as stack:
        hq.STATE = Path(folder)
        for port in ports:
            srv = sp.Popen(['iperf3','-s','-B',load.LO,'-p',str(port)],stdout=sp.DEVNULL)
            stack.callback(srv.wait,timeout=5)
            stack.callback(srv.terminate)
        for idx,depth in enumerate([8,16,32,32,16,8]):
            try:
                hq.update(None,cfg,ports)
                for d,field in enumerate(('dst_port','src_port')):
                    hq.tc(f'filter add dev lo parent ab00: protocol ip pref {90+d} flower '
                          f'ip_proto tcp {field} 18500 classid ab00:{hq.leaf(ports[0],d):x}')
                    for p in ports:
                        minor = hq.leaf(p,d)
                        hq.tc(f'qdisc change dev lo parent ab00:{minor:x} handle {minor:x}: fq '
                              f'limit 4096 flow_limit {depth} quantum 65536')
                sp.run(['ip','tcp_metrics','flush','all'],check=True)
                time.sleep(.25)
                load.case(cfg,ports,16,2000,30,phase=f'depth{depth}-{idx}')
                load.case(cfg,ports,1,1000,4,phase=f'after{depth}-{idx}')
            finally:
                hq.clear()
                assert hq.roots()[0]['kind']=='noqueue'
    print('QOS_COMPARE_OK')


if __name__ == '__main__':
    main()
