from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import json
import hq
import metrics
import net_profile as net
import performance as perf


class Sharing(unittest.TestCase):
    def setUp(self):
        self.prev={'time':0}
        self.cfg=json.loads(Path(__file__).with_name('policy.json').read_text())
        self.ceilings={}

    def step(self,up,down,ms=0):
        snap={'time':self.prev['time']+3}
        ports=list(range(16100,16100+len(up)))
        for d,rates in enumerate([up,down]):
            for p,v in zip(ports,rates):
                k=f'ab00:{hq.leaf(p,d):x}'
                snap[k]=self.prev.get(k,0)+v*375000
                snap[k+'q']=ms*125*v
        metrics.balance(self.cfg,ports,self.prev,snap,hq.leaf,lambda *a:None,self.ceilings)
        self.prev=snap

    def test_asymmetric_and_release(self):
        self.step([0,0],[0,0])
        self.step([11500,11500],[0,0])
        self.assertEqual(list(self.ceilings.values()),[12420,12420])
        self.step([100,100],[0,0])
        self.assertEqual(set(self.ceilings.values()),{24000})

    def test_queue_and_population(self):
        self.step([0]*8,[0]*8)
        self.step([9000,9000]+[0]*6,[0]*8,6)
        self.assertEqual(self.prev['pressure'],0)
        self.step([2250]*8,[0]*8,6)
        self.assertFalse(self.ceilings)
        self.step([2250]*8,[0]*8,6)
        self.assertEqual(set(self.ceilings.values()),{2910})

    def test_spare_and_waiting(self):
        self.assertEqual(metrics.share({1:500,2:21000,3:2000},24000,1500,set()),({2},21500))
        self.assertEqual(metrics.share({1:500,2:21000,3:2000},24000,1500,{3}),({2,3},11750))


class Host(unittest.TestCase):
    def test_tcp(self):
        self.assertEqual(net.ceiling('rtt:50/1',8*1024*net.MIB),25000000)
        self.assertEqual(net.ceiling('rtt:500/1',4*1024*net.MIB),64*net.MIB)
        self.assertEqual(net.cpu_mask([0,1,2,3]),'0000000f')
        self.assertEqual(net.cpu_mask([0,33]),'00000002,00000001')

    def test_revert_preserves_admin_change(self):
        with tempfile.TemporaryDirectory() as d,patch.object(net,'STATE',Path(d)/'state'):
            a,b=Path(d)/'a',Path(d)/'b'
            for p in (a,b):
                p.write_text('0')
            net.apply({a:'1',b:'1'})
            b.write_text('2')
            net.restore(json.loads(net.STATE.read_text()))
            self.assertEqual((net.current(a),net.current(b)),('0','2'))

    def test_meter(self):
        source=Path(__file__).resolve().parents[1].joinpath('lastos-limits.py').read_text()
        self.assertEqual(perf.meter(source),source)
        old='''class Meter:
    async def upload(self, reader, writer):
        while chunk := await reader.read(131072):
            writer.write(chunk)
            self.uploaded += len(chunk)
            await writer.drain()
        writer.write_eof()
'''
        self.assertIn('await asyncio.sleep(0)',perf.meter(old))
        custom=old.replace('await writer.drain()','await custom()')
        self.assertEqual(perf.meter(custom),custom)

    def test_deploy_rollback(self):
        for fail in (True,False):
            with tempfile.TemporaryDirectory() as d:
                root=Path(d)
                meter=root/'meter'
                metrics_path=root/'metrics.py'
                metrics_path.write_bytes(b'old metrics')
                meter.write_text('''class Meter:
    async def upload(self, reader, writer):
        while chunk := await reader.read(131072):
            writer.write(chunk)
            self.uploaded += len(chunk)
            await writer.drain()
        writer.write_eof()
''')
                before=meter.read_bytes()
                real=perf.digest
                def simulate_known(data):
                    if data==b'old metrics':
                        return 'aa7d9362932b8c889ba526788dc9796aae91548142cfe087ee668a9f90c60721'
                    return real(data)
                with patch.multiple(perf,HQ=root,METER=meter,METRICS=metrics_path,
                        PROFILE=root/'net_profile.py',UNIT=root/'perf.service',BACK=root/'backup',
                        digest=simulate_known,preflight=lambda:None,hq_ready=lambda:True),patch.object(perf,'system'),patch.object(perf,'restart') as restart:
                    if fail:
                        restart.side_effect=[RuntimeError('failed start'),None]
                        self.assertRaises(RuntimeError,perf.install)
                    else:
                        perf.install()
                        self.assertIn('pending_yield',meter.read_text())
                        self.assertTrue(perf.UNIT.is_file())
                        perf.rollback()
                    self.assertFalse(perf.UNIT.exists())
                    self.assertEqual(meter.read_bytes(),before)
                    self.assertEqual(metrics_path.read_bytes(),b'old metrics')

    def test_interrupted_rollback_retries_hq_only(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            back=root/'backup'
            back.mkdir()
            metrics_file=root/'metrics.py'
            metrics_file.write_bytes(b'old')
            (back/'metrics.py').write_bytes(b'old')
            meta={str(metrics_file):[perf.digest(b'old'),perf.digest(b'new')]}
            (back/'files.json').write_text(json.dumps(meta))
            with patch.multiple(perf,BACK=back,METRICS=metrics_file),patch.object(perf,'system') as ctl, \
                    patch.object(perf,'preflight') as check,patch.object(perf,'hq_ready') as ready, \
                    patch.object(perf.time,'sleep'):
                ready.return_value=False
                check.side_effect=RuntimeError('invalid')
                self.assertRaises(RuntimeError,perf.recover)
                self.assertTrue(back.exists())
                check.side_effect=None
                ready.side_effect=[False,True,True,True]
                perf.recover()
                self.assertFalse(back.exists())
                self.assertEqual(ctl.call_args_list[-2].args,('reset-failed','lastvn-hq'))
                self.assertEqual(ctl.call_args_list[-1].args,('start','lastvn-hq'))
