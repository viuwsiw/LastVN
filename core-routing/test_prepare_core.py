import unittest
from prepare_core import flatten


class Candidate(unittest.TestCase):
    def test_scoped(self):
        src=dict(dns=dict(servers=['localhost']),outbounds=[
            dict(protocol='vless',settings=dict(vnext=[dict(address='127.0.0.1',port=16101,
                 users=[dict(id='abc',encryption='none')])])),
            dict(protocol='socks',settings=dict(servers=[dict(address='::1',port=1080)]))])
        cfg=flatten(src)
        self.assertIn('vnext',src['outbounds'][0]['settings'])
        self.assertEqual(cfg['dns'],src['dns'])
        self.assertEqual(cfg['outbounds'][0]['settings']['id'],'abc')
        self.assertEqual(cfg['outbounds'][1]['settings']['address'],'::1')
        self.assertEqual(flatten(cfg),cfg)

    def test_refuse_ambiguous(self):
        peer=dict(address='::1',port=1080)
        for opts in [dict(servers=[peer,peer]),dict(servers=[peer],address='localhost'),
                     dict(servers=[dict(peer,users=[dict(passwd='x')])])]:
            self.assertRaises(ValueError,flatten,dict(outbounds=[dict(protocol='socks',settings=opts)]))
