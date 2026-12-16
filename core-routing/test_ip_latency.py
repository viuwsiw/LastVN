from unittest import TestCase
from unittest.mock import patch
from pathlib import Path
import tempfile
import ip_latency as m


class TestIP(TestCase):
    def setUp(self):
        self.old=dict(dst='default',gateway='192.0.2.1',dev='eth0',protocol='static',flags=[],metric=50)
        self.samples={(s,h):[(10,20) if s==m.VPN else (30,50)]*5 for s in (m.VPN,m.WEB) for h in m.TARGETS}

    def test_gate(self):
        def ok(r,source=m.WEB):
            return m.eligible(r,[source]*2,{m.VPN,m.WEB})
        self.assertTrue(ok(self.old))
        self.assertFalse(ok(self.old,m.VPN))
        for kwargs in (dict(protocol='dhcp'),dict(flags=['onlink']),dict(mtu=1450),dict(prefsrc=m.VPN)):
            self.assertFalse(ok(dict(self.old,**kwargs)))
        self.assertTrue(m.faster(self.samples))
        self.samples[m.VPN,'dns.google']=[(30,40)]*5
        self.assertFalse(m.faster(self.samples))
        self.samples[m.VPN,'dns.google']=[]
        self.assertFalse(m.faster(self.samples))

    def test_change(self):
        with patch.object(m,'default',return_value=self.old),patch.object(m.sp,'run') as run:
            m.change(self.old,dict(self.old,prefsrc=m.VPN))
            self.assertEqual(run.call_args.args[0],['ip','-4','route','change','default','via','192.0.2.1','dev','eth0','proto','static','metric','50','src',m.VPN])
            self.assertRaises(RuntimeError,m.change,{},self.old)
            run.assert_called_once()

    def test_revert(self):
        live=dict(self.old)
        def change(before,after):
            self.assertEqual(live,before)
            live.clear()
            live.update(after)
        with (tempfile.TemporaryDirectory() as d,patch.object(m,'SAVE',Path(d)/'before'),
              patch.object(m,'change',side_effect=change),patch.object(m,'default',return_value=live),
              patch.object(m,'sources',return_value=[m.VPN]*2),patch.object(m,'sample',return_value=(1,3)),
              patch.object(m,'series',return_value=[(40,70)]*3) as series):
            self.assertRaises(RuntimeError,m.apply,self.old,self.samples)
            self.assertEqual(live,self.old)
            self.assertFalse(m.SAVE.exists())
            series.return_value=[(10,20)]*3
            m.apply(self.old,self.samples)
            self.assertEqual(live['prefsrc'],m.VPN)
            m.rollback()
            self.assertEqual(live,self.old)
