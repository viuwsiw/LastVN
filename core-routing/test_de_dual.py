import copy
from unittest import TestCase
from unittest.mock import patch
import tempfile
from pathlib import Path
import json
import de_dual as d


class TestDE(TestCase):
    def setUp(self):
        self.cfg={'outbounds':[dict(tag='direct',protocol='freedom',settings=dict(targetStrategy='ForceIPv6v4',
                 finalRules=[dict(action='block',ip=['geoip:private'])])),dict(tag='ru-v4',protocol='socks')],
                 'routing':dict(rules=[dict(outboundTag='block')]),
                 'dns':dict(queryStrategy='UseIP',servers=['2606:4700:4700::1111','2001:4860:4860::8888'])}

    def test_policy(self):
        new=d.configure(copy.deepcopy(self.cfg))
        self.assertEqual(new['routing'],self.cfg['routing'])
        self.assertEqual(new['outbounds'][1],self.cfg['outbounds'][1])
        direct=new['outbounds'][0]
        self.assertEqual(direct['settings']['finalRules'],self.cfg['outbounds'][0]['settings']['finalRules'])
        self.assertEqual(direct['streamSettings']['sockopt']['domainStrategy'],'ForceIP')
        self.assertIn('1.1.1.1',new['dns']['servers'])
        self.assertEqual(new,d.configure(copy.deepcopy(new)))

    def test_reject(self):
        self.cfg['outbounds'][0]['sendThrough']='127.0.0.1'
        self.assertRaises(ValueError,d.configure,self.cfg)

    def test_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            paths={root/'a.json':'lastos-limits',root/'b.json':'xray'}
            for p in paths:
                p.write_text(json.dumps(self.cfg))
            with patch.object(d,'UNITS',paths),patch.object(d,'BACK',root/'backup'),patch.object(d,'ready',return_value=True),patch.object(d.sp,'run'),patch('test_dualstack.test'),patch.object(d,'restart',side_effect=[RuntimeError(),None]),patch.object(d.os,'fchown'):
                with patch.object(Path,'stat',autospec=True,side_effect=self.fake_stat(Path.stat)):
                    self.assertRaises(RuntimeError,d.install,'apply')
                for p in paths:
                    self.assertEqual(json.loads(p.read_bytes()),self.cfg)

    @staticmethod
    def fake_stat(original):
        def read(p,*a,**kw):
            st=original(p,*a,**kw)
            return type(st)(st[:4]+(0,)+st[5:])
        return read
