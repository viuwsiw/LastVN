import json
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import unittest
import socket
from unittest.mock import patch

import hq
import load_audit as audit

BASE = json.loads(Path(__file__).with_name('policy.json').read_text())
PORTS = list(range(16100,16132))
LIMITS = {str(i):dict(port=p,mbps=100 if i==3 else 0) for i,p in enumerate(PORTS)}
CFG = dict(BASE, scheduler='demand', priority_accounts=['1','3'])


class Demand(unittest.TestCase):
    def test_metrics_failure_does_not_leave_stale_limits(self):
        cfg = dict(BASE,pir=3500)
        ceilings = {hq.leaf(16100,0):1800, hq.leaf(16100,1):3500}
        with patch.object(hq,'htb') as tc:
            hq.release_adaptive(cfg,PORTS,ceilings)
            hq.release_adaptive(cfg,PORTS,ceilings)
            tc.assert_called_once_with('2',0x100,1500,3500,'change')
        self.assertFalse(ceilings)

    def test_floor(self):
        for size in (1,8,16,32):
            config = hq.runtime(CFG,PORTS[:size],LIMITS)
            self.assertEqual(config['cir'],1)
            self.assertEqual(config['pir'],24000)
            self.assertEqual(config['_preferred_ports'],(16101,16103) if size>3 else ())
        self.assertEqual(CFG['cir'],1500)
        self.assertEqual(LIMITS['3']['mbps'],100)
        self.assertEqual(hq.runtime(BASE,PORTS[:8],LIMITS), BASE)
        self.assertRaises(ValueError,hq.runtime,BASE,PORTS,LIMITS)
        for kwargs in (dict(cir=0),dict(pir=25000),dict(scheduler='fallback'),dict(flow_limit=0),
                       dict(priority_accounts='1'),dict(pool=16,cir=1,pir=16)):
            self.assertRaises(ValueError,hq.runtime,CFG|kwargs,PORTS,LIMITS)

    def test_disable_and_restore(self):
        cfg = hq.runtime(CFG,PORTS,dict(LIMITS, **{'1':dict(port=16101,blocked=True)}))
        self.assertEqual(cfg['_preferred_ports'],(16103,))
        with patch.object(hq,'tc') as tc:
            hq.update((CFG,PORTS),cfg,PORTS)
            changes = [r.args[0] for r in tc.call_args_list if 'quantum 131072' in r.args[0]]
            self.assertEqual(len(changes),2)
            for i,line in enumerate(changes):
                self.assertIn(f'classid ab00:{hq.leaf(16103,i):x} ',line)
                self.assertIn('ceil 24000mbit',line)


def kernel():
    assert [r['ifname'] for r in json.loads(sp.check_output(['ip','-j','link']))] == ['lo']
    sp.run(['ip','link','set','lo','up'],check=True)
    with socket.create_server(('127.0.0.1',19449)) as srv:
        with socket.create_connection(srv.getsockname(), timeout=2) as client, srv.accept()[0] as peer:
            # ss omits bytes_acked before the first acknowledged payload.
            peer.sendall(b'a')
            assert client.recv(1) == b'a'
            a = audit.tcp_snapshot()
            assert a, audit.command('ss', '-HntieO', 'sport = :19449')
            peer.sendall(b'x'*512)
            assert client.recv(512, socket.MSG_WAITALL) == b'x'*512
            b = audit.tcp_snapshot()
            assert audit.tcp_delta(a,b,1)[0]['WS1'] > 0, (a,b)
            print('SS_OK')
    audit.workers()
    with tempfile.TemporaryDirectory() as folder:
        hq.STATE = Path(folder)
        old = None
        try:
            for n in (1,8,16,32,8,1):
                ports = PORTS[:n]
                depth = 32 if n>=16 else 8
                old = hq.update(old, hq.runtime(dict(CFG,flow_limit=depth),ports,LIMITS),ports)
                rows = json.loads(hq.tc('-j qdisc show dev lo'))
                depths = [r.get('options', r)['flow_limit'] for r in rows if r.get('kind')=='fq']
                assert depths == [depth]*2*n, depths
                data = audit.classes(json.loads(hq.tc('-s -d -j class show dev lo')))
                assert len(data)==2*n
                for (port, d), row in data.items():
                    assert row['ceil']==24000 and row['rate']==1
                    assert row['quantum']==(131072 if port in (16101,16103) else 65536), row
                print('KERNEL_OK', n)
        finally:
            hq.clear()
            assert hq.roots()[0]['kind']=='noqueue'


if __name__ == '__main__':
    if sys.argv[1:] == ['kernel']:
        kernel()
    else:
        unittest.main()
