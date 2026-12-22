import unittest
import dns_incy as d


class Incy(unittest.TestCase):
    def test_profile(self):
        p = d.profile('a'*32, dict(hostname='example.org', tls_port=443, path='/ws'))
        self.assertEqual(p['dns']['servers'], ['https://9.9.9.9/dns-query','https://1.1.1.1/dns-query'])
        self.assertFalse(p['dns']['disableFallback'])
        self.assertFalse(p['dns']['enableParallelQuery'])
        proxy, dns = p['outbounds']
        self.assertEqual(proxy['settings']['vnext'][0]['address'], d.EDGE)
        self.assertEqual(proxy['streamSettings']['tlsSettings']['serverName'], 'example.org')
        self.assertEqual(dns['settings']['nonIPQuery'], 'reject')
        self.assertEqual(p['routing']['rules'][0]['inboundTag'], [p['dns']['tag']])
        self.assertEqual(p['routing']['rules'][1]['port'], 53)
        self.assertEqual(p['inbounds'][0]['listen'], '127.0.0.1')

    def test_invalid_ws(self):
        with self.assertRaises(RuntimeError):
            d.profile('a'*32, dict(hostname='bad host', tls_port=443, path='/ws'))
