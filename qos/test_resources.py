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


class RUHardware(unittest.TestCase):
    def test_role(self):
        for marker,n,expected in [('RU',1,'RU'),('RU',2,'RU'),('RU',3,None),
                                   ('DE',4,'DE'),('DE',5,'DE'),('DE',2,None),('',2,None)]:
            markers={'DE':'/etc/lastvn-central-de','RU':'/etc/lastvn-web-ru.json'}
            with self.subTest(marker=marker,n=n), patch.object(r.os,'cpu_count',return_value=n), \
                 patch.object(Path,'is_file',lambda p:str(p)==markers.get(marker)):
                if expected:
                    self.assertEqual(r.role(),expected)
                else:
                    self.assertRaises(RuntimeError,r.role)

    def test_split_group(self):
        for mode,weight in enumerate((100,100,150,200)):
            entry=('lastvn-ru6-egress','cpu.weight',100,weight)
            self.assertIn(entry,list(r.params('RU',mode)))
            self.assertNotIn(entry,list(r.params('DE',mode)))

    def test_steering_read_only(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(r,'PROC',Path(tmp)), \
             patch.object(r.os,'sched_getaffinity',return_value={0,1}):
            nic=Path(tmp)/'net0'
            mask=nic/'queues/rx-0/rps_cpus'
            mask.parent.mkdir(parents=True)
            mask.write_text('00000003')
            (r.PROC/'softirqs').write_text(' NET_RX: 110 190\n')
            self.assertEqual(r.steering([100,100],nic)['net_rx_delta'],{0:10,1:90})
            self.assertEqual(r.steering([],nic)['net_rx_delta'],{})
            self.assertEqual(r.steering([],nic)['rps'],{'rx-0':'00000003'})
            self.assertEqual(mask.read_text(),'00000003')
