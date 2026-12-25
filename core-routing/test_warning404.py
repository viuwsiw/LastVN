import json
import re
import unittest
import warning404 as w


class Warning(unittest.TestCase):
    def test_domain_list(self):
        def matches(host):
            name = host.encode('idna').decode('ascii').lower()
            return any((name == p[7:] or name.endswith('.'+p[7:])) if p.startswith('domain:')
                       else re.search(p[7:], name) for p in w.extra_domains())
        for host in ['1wxefr.top', 'www.1wxefr.top', '1win-123.example', 'casino.example',
                     'казино.рф', 'наркошоп.рф', 'narko-shop.example', 'rutracker.org', 'rutor.info']:
            self.assertTrue(matches(host),host)
        for host in ['lastvn.ru','google.com','ya.ru','drugstore.example','not1wxefr.top','store.example']:
            self.assertFalse(matches(host),host)

    def test_keywords(self):
        def matches(host):
            return any(re.search(p[7:],host) for p in w.patterns())
        for word in w.WORDS:
            for sep in ('-','.',''):
                host = 'www.'+word.replace(' ',sep)+'.example'
                self.assertTrue(matches(host),host)
                self.assertTrue(matches(host.encode('idna').decode()),host)
        for host in ['lastvn.ru','store.example','monitor.example','doctor.example','торт.рф','gov.ru']:
            self.assertFalse(matches(host),host)
        self.assertTrue(matches('RuTorrent.example'))

    def test_de(self):
        nginx = b'''server {
    listen 80;
    server_name lastvn.ru;
    location = / { return 308 https://lastvn.ru/; }
}
server {
    server_name lastvn.ru;
    location = /vpn {
        root /opt/lastvn-portal;
        try_files /index.html =404;
    }
}
'''
        rules = [dict(outboundTag='block', ip=['geoip:private']),
                 dict(outboundTag='direct', domain=['domain:example.org']),
                 dict(outboundTag='ru-v4', domain=['domain:ru'])]
        cfg = dict(outbounds=[dict(tag='block',protocol='blackhole')],routing=dict(rules=rules))
        files = {'first':nginx,'second':nginx.replace(b'/vpn ',b'/ '),w.GW:json.dumps(cfg).encode()}
        patched = w.plan(files)
        old = w.plan(files, legacy=True)
        v2 = w.plan(files, version2=True)
        self.assertEqual(patched, w.plan(v2))
        self.assertEqual(v2['first'], patched['first'])
        self.assertEqual(v2['second'], patched['second'])
        self.assertNotEqual(patched,old)
        self.assertEqual(patched,w.plan(old))
        self.assertIn(b'location = /warning404 { return 303 https://lastvn.ru/warning404;',patched['first'])
        self.assertEqual(patched,w.plan(patched))
        for key in ['first','second']:
            self.assertEqual(patched[key].count(b'location = /warning404'),2)
            self.assertIn(b'noindex',patched[key])
        self.assertEqual(sum(body.count(b'listen 127.0.0.1:29445;') for body in patched.values()),1)
        updated = json.loads(patched[w.GW])
        routes = updated['routing']['rules']
        for r in routes[1:3]:
            self.assertIn('domain:1wxefr.top',r['domain'])
        self.assertEqual([(r['network'],r['port'],r['outboundTag']) for r in routes[1:3]],
                         [('tcp','80',w.TAG),('tcp,udp','443','block')])
        del routes[1:3]
        settings = updated['outbounds'].pop()['settings']
        self.assertEqual(settings['redirect'],w.DEST)
        self.assertEqual(settings['finalRules'], [
            dict(action='allow',network='tcp',ip=['127.0.0.1/32'],port='29445'),
            dict(action='block',ip=['0.0.0.0/0','::/0'])])
        self.assertEqual(updated,cfg)
        with self.assertRaises(ValueError):
            w.website(nginx+nginx,True)
        with self.assertRaises(ValueError):
            w.website(nginx+b'# /warning404',True)


if __name__ == '__main__':
    unittest.main()
