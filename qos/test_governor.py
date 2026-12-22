import json
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

import governor as g
import metrics


class TestGovernor(unittest.TestCase):
    def test_sustained_load_and_recovery(self):
        for score, target in [(39,0),(40,1),(60,2),(80,3),(90,4)]:
            p = g.Governor()
            self.assertEqual(p.update(0,score),0)
            self.assertEqual(p.update(5,score),0)
            self.assertEqual(p.update(6,score),target)
            self.assertEqual(p.update(10,score-4),target)
            self.assertEqual(p.update(45,score-4),target)
            self.assertEqual(p.update(46,0),target)
            self.assertEqual(p.update(75,0),target)
            self.assertEqual(p.update(76,0),0)

    def test_spike(self):
        p = g.Governor()
        for i in range(60):
            self.assertEqual(p.update(i*3,98 if i%2 else 0),0)

    def test_signals(self):
        with tempfile.TemporaryDirectory() as d, patch.object(g,'PROC',Path(d)):
            mem = Path(d)/'meminfo'
            mem.write_text('MemTotal: 1000 kB\nMemAvailable: 600 kB')
            def score(busy=0,irq=0,steal=0):
                return g.pressure(dict(cpu0=(0,)*8,cpu1=(0,)*8),
                    dict(cpu0=(0,0,0,100,0,0,0,0),cpu1=(busy,0,0,100-busy-irq-steal,0,0,irq,steal)))
            self.assertEqual(score(95),95)
            self.assertEqual(score(irq=45),90)
            self.assertEqual(score(steal=22),88)
            (Path(d)/'pressure').mkdir()
            (Path(d)/'pressure'/'io').write_text('some avg10=20.0 avg60=2')
            self.assertEqual(score(),80)
            mem.write_text('MemTotal: 1000 kB\nMemAvailable: 45 kB')
            self.assertEqual(score(),95)

    @patch.object(g,'connections',return_value=Counter())
    @patch.object(g,'ticks',return_value={'cpu0':(1,)*8})
    @patch.object(g,'pressure',return_value=0)
    def test_queue_and_stale(self,pressure,ticks,scan):
        w = g.Worker()
        for t in range(0,40,3):
            w.network = t,85
            w.step(t)
        self.assertEqual(w.policy.level,3)
        self.assertLess(scan.call_count,8)
        self.assertIsNone(w.counts(100))
        for t in range(42,100,3):
            w.step(t)
        self.assertEqual(w.policy.level,0)

    def test_no_socket_data_does_not_stop_rates(self):
        w = g.Worker()
        def tc(cmd):
            return json.dumps([dict(handle='ab00:'+str(i),kind='htb',bytes=500,packets=5,
                                    qlen=75,drops=0) for i in (0,1)])
        with tempfile.TemporaryDirectory() as d:
            data = metrics.sample(Path(d),[16201],{},tc,lambda p,i:i,w)
            text = (Path(d)/'lastvn.prom').read_text()
            self.assertNotIn('lastvn_connections',text)
            self.assertEqual(w.network[1],65)
            self.assertEqual(data['ab00:1'],500)
            self.assertEqual(data['ab00:0'],500)

    @patch.object(g.subprocess,'check_output',return_value='0 0 127.0.0.1:16201 127.0.0.1:12345\n')
    def test_counter(self,scan):
        self.assertEqual(g.connections(),{'127.0.0.1:16201':1})

    @patch.object(g,'connections',side_effect=OSError)
    @patch.object(g,'ticks',return_value={'cpu0':(1,)*8})
    @patch.object(g,'pressure',return_value=97)
    def test_ss_failure_does_not_mask_pressure(self,*mocks):
        worker = g.Worker()
        for stamp in range(0,13,3):
            worker.step(stamp)
        self.assertEqual(worker.policy.level,4)
        self.assertIsNone(worker.counts(12))
