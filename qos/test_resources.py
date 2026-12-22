import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import resources as r


class Adaptive(unittest.TestCase):
    def setUp(self):
        root=Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.multiple(r,PROC=root,SYSTEM=root,RUN=root))
        self.dir=root/'xray.service'
        self.dir.mkdir()
        self.cpu=self.dir/'cpu.weight'
        self.cpu.write_text('100')
        self.low=self.dir/'memory.low'
        self.low.write_text('0')

    def test_levels(self):
        (r.PROC/'meminfo').write_text('MemTotal: 1000 kB\nMemAvailable: 650 kB\n')
        for busy,expected in [(3,0),(40,1),(67,1),(75,2),(96,3)]:
            s=r.sample({'cpu0':[0]*8},{'cpu0':[busy,0,0,100-busy,0,0,0,0]})
            self.assertEqual(r.level(s,'DE',1),expected)
            self.assertEqual(r.level(s,'RU',1),2 if busy==67 else expected)
        s.update(cpu=0,peak=0,psi={'memory':14})
        self.assertEqual(r.level(s,'DE',0),3)

    def test_spike_and_recovery(self):
        policy=r.Policy()
        for now,target,want in [(0,3,1),(2,1,1),(5,2,1),(15,2,2),(16,3,2),
                                (20,3,3),(22,0,3),(60,0,3),(62,0,0)]:
            self.assertEqual(policy.step(now,target),want)

    def test_observe_and_custom(self):
        self.cpu.write_text('1000')
        c=r.Controller('DE')
        self.assertEqual(c.reconcile(3,True)['xray/cpu.weight'],[1000,'preserve'])
        self.assertFalse(c.path.exists())
        self.assertEqual(self.low.read_text(),'0')
        self.low.write_text('max')
        c.reconcile(3)
        self.assertEqual(c.changes,{})

    def test_crash_and_manual_change(self):
        for role,high in [('DE',400),('RU',200)]:
            self.cpu.write_text('100')
            c=r.Controller(role)
            c.reconcile(3)
            self.assertEqual(int(self.cpu.read_text()),high)
            self.assertGreater(int(self.low.read_text()),0)
            self.low.write_text('4096')
            r.Controller(role).restore()
            self.assertEqual(self.cpu.read_text(),'100')
            self.assertEqual(self.low.read_text(),'4096')
            self.low.write_text('0')

    def test_recreated_group_and_dry_run(self):
        c=r.Controller('DE')
        self.low.unlink()
        c.reconcile(2)
        journal=c.path.read_bytes()
        self.cpu.rename(self.dir/'previous')
        self.cpu.write_text('250')
        r.Controller('DE').reconcile(3,True)
        self.assertEqual(c.path.read_bytes(),journal)
        c.restore()
        self.assertEqual(self.cpu.read_text(),'250')

    def test_failed_write(self):
        c=r.Controller('DE')
        with patch.object(r,'put',side_effect=OSError()):
            self.assertRaises(OSError,c.reconcile,3)
        self.assertTrue(c.path.exists())
        r.Controller('DE').restore()
        self.assertEqual(r.Controller('DE').changes,{})
