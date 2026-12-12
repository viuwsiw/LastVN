import json
import runpy
import unittest
import uuid
from pathlib import Path
import hq


class Mapping(unittest.TestCase):
    def setUp(self):
        compiler = runpy.run_path(str(Path(__file__).resolve().parents[1]/'lastos-limits.py'))['compile_configs']
        clients = [{'email':str(i),'id':str(uuid.uuid4())} for i in range(8)]
        self.limits = {c['email']:{'port':16100+i} for i,c in enumerate(clients)}
        listeners = [dict(protocol='vless',tag=tag,settings=dict(clients=clients))
                     for tag in ('main','lastvn-tcp','lastvn-tls-ws')]
        self.x = json.loads(compiler(dict(inbounds=listeners,outbounds=[]), self.limits)[0])

    def device(self):
        item = dict(protocol='vless', tag='device-qos-18443', port=18443,
                    streamSettings=dict(network='xhttp', security='reality'),
                    settings=dict(clients=[dict(email='device-qos-iphone', id=str(uuid.uuid4()))]))
        self.x['inbounds'].insert(0,item)
        return item

    def test_legacy_device(self):
        self.device()
        excluded = []
        self.assertEqual(hq.accounts(self.x,self.limits,excluded),list(range(16100,16108)))
        self.assertEqual(excluded,[18443])

    def test_mixed_device(self):
        clients = self.x['inbounds'][0]['settings']['clients']
        item = self.device()
        item['settings']['clients'] = clients + item['settings']['clients']
        for order in (self.x['inbounds'], list(reversed(self.x['inbounds']))):
            excluded = []
            self.assertEqual(hq.accounts(dict(self.x, inbounds=order), self.limits, excluded),
                             list(range(16100,16108)))
            self.assertEqual(excluded, [18443])

    def test_wrong_device_copy(self):
        self.device()['settings']['clients'].append(dict(email='0', id=str(uuid.uuid4())))
        self.assertRaisesRegex(ValueError,'Unverified',hq.accounts,self.x,self.limits)

    def test_extra_unknown_device(self):
        self.device()['settings']['clients'].append(dict(email='other', id=str(uuid.uuid4())))
        self.assertRaises(ValueError,hq.accounts,self.x,self.limits)

    def test_unknown_user(self):
        self.device()['tag'] = 'ordinary'
        with self.assertRaisesRegex(ValueError,'Missing LastOS account'):
            hq.accounts(self.x,self.limits)

    def test_shared_id(self):
        key = self.x['inbounds'][0]['settings']['clients'][0]['id']
        self.device()['settings']['clients'][0]['id'] = key
        self.assertRaises(ValueError,hq.accounts,self.x,self.limits)

    def test_only_legacy(self):
        self.x['inbounds'] = [self.device()]
        self.assertRaises(ValueError,hq.accounts,self.x,{})

    def test_merge(self):
        self.assertEqual(hq.accounts(self.x,self.limits),list(range(16100,16108)))

    def test_collision(self):
        self.limits['0']['port'] = 16101
        self.assertRaises(ValueError,hq.accounts,self.x,self.limits)

    def test_uuid(self):
        clients = self.x['inbounds'][0]['settings']['clients']
        clients[1]['id'] = clients[0]['id']
        self.assertRaises(ValueError,hq.accounts,self.x,self.limits)

    def test_bypass(self):
        self.x['routing']['rules'].insert(0,dict(outboundTag='direct'))
        self.assertRaises(ValueError,hq.accounts,self.x,self.limits)

    def test_release(self):
        import metrics
        cfg = json.loads(Path(__file__).with_name('policy.json').read_text())
        calls, ceilings = [], {}
        def step(prev, up, down):
            data = {'time':prev['time']+3}
            for p in (16100,16101):
                for d, speed in enumerate((up,down)):
                    k = f'ab00:{hq.leaf(p,d):x}'
                    data[k] = prev.get(k,0)+speed*375000
            metrics.balance(cfg,[16100,16101],prev,data,hq.leaf,
                            lambda *args: calls.append(args),ceilings)
            return data
        prev = step(step({'time':0},0,0),5900,5900)
        self.assertEqual(len(calls),4)
        self.assertEqual(set(ceilings.values()),{6210})
        step(prev,0,5900)
        self.assertEqual(len(calls),8)
        self.assertEqual(set(ceilings.values()),{24000})

    def test_budget(self):
        cfg = json.loads(Path(__file__).with_name('policy.json').read_text())
        hq.validate(cfg,range(8))
        for change in (dict(cir=2000),dict(pir=25000),dict(interval=0)):
            self.assertRaises(ValueError,hq.validate,cfg | change,range(8))


if __name__ == '__main__':
    unittest.main()
