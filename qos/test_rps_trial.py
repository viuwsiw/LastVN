from pathlib import Path
from unittest import TestCase
from unittest.mock import patch
from tempfile import TemporaryDirectory
import rps_trial as r


class Trial(TestCase):
    def setUp(self):
        root=Path(self.enterContext(TemporaryDirectory()))
        nic=root/'net0'
        mask=nic/'queues/rx-0/rps_cpus'
        mask.parent.mkdir(parents=True)
        mask.write_text('0000')
        (nic/'ifindex').write_text('2')
        self.enterContext(patch.multiple(r,ROOT=root,NIC=nic,MASK=mask,STATE=root/'active',SCRIPT=root/'rps.py'))
        self.enterContext(patch.object(r.os,'sched_getaffinity',return_value={0,1,2,3}))
        self.run_cmd=self.enterContext(patch.object(r.sp,'run'))

    def test_auto_manual_and_stale_timer(self):
        r.start()
        self.assertEqual(r.mask(),15)
        timer=self.run_cmd.call_args_list[0].args[0]
        self.assertIn('--on-active=300s',timer)
        self.assertEqual(r.SCRIPT.read_bytes(),Path(r.__file__).read_bytes())
        self.assertRaises(RuntimeError,r.start)
        r.rollback()
        self.assertEqual(r.mask(),0)
        r.start()
        r.rollback(timer[-1])
        self.assertEqual(r.mask(),15)
        r.rollback(self.run_cmd.call_args_list[-2].args[0][-1])
        self.assertEqual(r.mask(),0)

    def test_timer_failed(self):
        self.run_cmd.side_effect=[None,RuntimeError('timer unavailable')]
        self.assertRaises(RuntimeError,r.start)
        self.assertEqual(r.mask(),0)
        self.assertFalse(r.STATE.exists())

    def test_preserve_other_settings(self):
        r.start()
        r.MASK.write_text('3')
        r.rollback()
        self.assertEqual(r.mask(),3)
        self.assertRaises(RuntimeError,r.start)

    def test_multiple_queues(self):
        (r.NIC/'queues/rx-1').mkdir()
        self.assertRaises(RuntimeError,r.start)
        self.run_cmd.assert_not_called()

    def irq(self,cpu):
        proc=r.ROOT/'proc'
        self.enterContext(patch.object(r,'PROC',proc))
        (r.NIC/'device').symlink_to(r.ROOT/'virtio2')
        folder=proc/'irq/27'
        folder.mkdir(parents=True)
        (proc/'interrupts').write_text(' 26: 100 virtio1-input.0\n 27: 20 PCI-MSI virtio2-input.0\n 28: 99 virtio2-output.0\n')
        (folder/'effective_affinity_list').write_text(cpu)

    def test_game(self):
        self.irq('0')
        r.start(game=True)
        self.assertEqual(r.mask(),14)
        r.rollback(self.run_cmd.call_args_list[0].args[0][-1])
        self.assertEqual(r.mask(),0)

    def test_game_nonzero_irq_and_other_change(self):
        self.irq('2')
        r.start(game=True)
        self.assertEqual(r.mask(),11)
        r.MASK.write_text('f')
        r.rollback()
        self.assertEqual(r.mask(),15)

    def test_shared_cpu_mask(self):
        self.irq('0-3')
        self.assertRaises(RuntimeError,r.start,True)
        self.run_cmd.assert_not_called()

    def test_old_rollback(self):
        r.STATE.write_text('old 2')
        r.MASK.write_text('f')
        r.rollback('old')
        self.assertEqual(r.mask(),0)

    def test_game_irq_moves(self):
        with patch.object(r,'receive_cpu',side_effect=[0,1]):
            self.assertRaises(RuntimeError,r.start,True)
        self.assertEqual(r.mask(),0)
        self.assertFalse(r.STATE.exists())

    def test_ru_pair_and_restore(self):
        with patch.object(r.os,'sched_getaffinity',return_value={0,1}):
            r.start(ru=True)
            self.assertEqual(r.mask(),3)
            r.rollback()
            self.assertEqual(r.mask(),0)
            self.irq('0')
            r.start(game=True,ru=True)
            self.assertEqual(r.mask(),2)
            r.rollback()
            self.assertEqual(r.mask(),0)

    def test_ru_wrong_hardware(self):
        self.assertRaises(RuntimeError,r.start,ru=True)
        with patch.object(r.os,'sched_getaffinity',return_value={0,1}):
            self.irq('3')
            self.assertRaises(RuntimeError,r.start,game=True,ru=True)
        self.run_cmd.assert_not_called()
