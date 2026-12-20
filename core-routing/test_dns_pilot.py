import json
import unittest

import dns_pilot as d


class Pilot(unittest.TestCase):
    def setUp(self):
        tag = 'lastos-limit-mama_test'
        self.server = dict(inbounds=[dict(type='hysteria2', listen=d.EDGE, listen_port=19461,
            obfs=dict(type='salamander', password='shared'),
            users=[dict(name='other', password='excluded'), dict(name=d.USER, password='chosen')])],
            outbounds=[dict(tag=tag, server=d.LOCAL, server_port=16100)],
            route=dict(rules=[dict(auth_user=[d.USER], action='route', outbound=tag)]))

    def test_isolated(self):
        cfg = d.config(self.server, dict(port=16100), [31000, 31001])
        self.assertNotIn('excluded', json.dumps(cfg))
        self.assertEqual(cfg['outbounds'][0]['password'], 'chosen')
        self.assertEqual([x['listen'] for x in cfg['inbounds']], [d.LOCAL]*2)
        for s in cfg['dns']['servers']:
            self.assertEqual((s['type'], s['detour']), ('https', 'pilot'))
            self.assertTrue(s['tls']['enabled'])
            self.assertFalse(s['tls'].get('insecure'))
        self.assertEqual(cfg['dns']['rules'][-1], dict(action='reject'))

    def test_no_bypass(self):
        for policy in [dict(port=16101), dict(port=16100, blocked=True)]:
            with self.assertRaises(RuntimeError):
                d.config(self.server, policy, [31000, 31001])
        self.server['route']['rules'].clear()
        with self.assertRaises(RuntimeError):
            d.config(self.server, dict(port=16100), [31000, 31001])
