import json
import re
import unittest
import warning404 as w


class Warning(unittest.TestCase):
    def test_tracker_and_mirror_names(self):
        def matches(host, entries):
            for entry in entries:
                kind, name = entry.split(':',1)
                if kind == 'regexp' and re.search(name,host):
                    return True
                if kind == 'full' and host == name:
                    return True
                if kind == 'domain' and (host == name or host.endswith('.'+name)):
                    return True
            return False
        for label in ('utorrent','itorrent','rutorrent','rutracker','ru-tracker'):
            for zone in ('ru','com','net','org','info','xyz','su','top','co.uk'):
                self.assertTrue(matches('www.'+label+'.'+zone,w.tracker_domains()))
        for name in ('1-x-bet.example','1x-bet.example','1-win.example','1wxefr.top','1wxblh.life'):
            self.assertTrue(matches(name,w.mirror_domains()))
        for name in ('1world.example','1x.example','tracker.example','playground.ru','lastvn.ru'):
            self.assertFalse(matches(name,w.tracker_domains()+w.mirror_domains()))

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
        v3 = w.plan(files, version3=True)
        v4 = w.plan(files, version4=True)
        v5 = w.plan(files, version5=True)
        self.assertEqual(patched, w.plan(v5))
        self.assertEqual(patched, w.plan(v4))
        self.assertEqual(patched, w.plan(v3))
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
            self.assertIn('domain:xn--80aneakq5ade5a9a.xn--p1ai',r['domain'])
            self.assertIn('domain:xn----9sbdghb3btcbbvi1a0db.xn--p1ai',r['domain'])
            self.assertNotIn('domain:xn--p1ai',r['domain'])
            for name in ('gov.ua','ab3.army','lobbyx.army','azov.org.ua','azov.army'):
                self.assertIn('domain:'+name, r['domain'])
            for suffix in ('org.ua','army','gosuslugi.ru','ru'):
                self.assertNotIn('domain:'+suffix, r['domain'])
        for r in routes[1:4]:
            self.assertIn('domain:ua', r['domain'])
            self.assertIn('domain:xn--j1amh', r['domain'])
        self.assertEqual(patched['first'],v5['first'])
        self.assertEqual(patched['second'],v5['second'])
        self.assertEqual([(r['network'],r['port'],r['outboundTag']) for r in routes[1:3]],
                         [('tcp','80',w.TAG),('tcp,udp','443','block')])
        self.assertEqual(routes[3]['outboundTag'], 'block')
        self.assertNotIn('port',routes[3])
        self.assertIn('full:tracker.opentrackr.org',routes[3]['domain'])
        del routes[1:4]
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
