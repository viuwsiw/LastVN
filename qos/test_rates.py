import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import hq
import rates


class Rates(unittest.TestCase):
    def test_budget(self):
        cfg=json.loads(Path(__file__).with_name('policy.json').read_text())
        self.assertEqual(cfg['cir'],1500)
        hq.validate(cfg,range(8))
        self.assertRaises(ValueError,hq.validate,cfg,range(9))

    def test_live(self):
        with TemporaryDirectory() as d:
            root=Path(d)
            policy=root/'policy'
            limits=root/'limits'
            home=root/'index'
            home.write_text('до 1 Гбит/с')
            initial=dict(json.loads(Path(__file__).with_name('policy.json').read_text()),cir=1000)
            policy.write_text(json.dumps(initial))
            original={str(i):dict(port=16100+i,mbps=v,quota=122) for i,v in enumerate([0,500,1000,2000])}
            limits.write_text(json.dumps(original))
            def plan():
                return (json.loads(policy.read_text()),list(range(16100,16104))),3
            def save(items):
                limits.write_text(json.dumps(items))
            with patch.multiple(hq,POLICY=policy,LIMITS=limits,plan=plan,owned=lambda:True),patch.multiple(rates,BACK=root/'backup',HOME=home),patch.object(rates.runpy,'run_path',return_value={'save_live':save}),patch.object(rates,'verify') as check:
                rates.apply(False)
                self.assertEqual(json.loads(policy.read_text()),dict(initial,cir=1500))
                self.assertEqual([x['mbps'] for x in json.loads(limits.read_text()).values()],[0,500,1500,2000])
                self.assertEqual(home.read_text(),'до 1,5 Гбит/с')
                rates.apply(True)
                self.assertEqual(json.loads(policy.read_text()),initial)
                self.assertEqual(json.loads(limits.read_text()),original)
                self.assertEqual(home.read_text(),'до 1 Гбит/с')
                check.side_effect=[None,RuntimeError('timeout'),None]
                self.assertRaises(RuntimeError,rates.apply,False)
                self.assertEqual(json.loads(policy.read_text()),initial)


if __name__=='__main__':
    unittest.main()
