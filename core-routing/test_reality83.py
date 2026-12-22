import json
from pathlib import Path
import runpy
import sys
import unittest
from urllib.parse import urlsplit
import reality83 as r

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'portal'))
import native_https as n


class Migration(unittest.TestCase):
    def test_subscription(self):
        src = (ROOT/'lastos-subscriptions.py').read_text()
        ns = runpy.run_path(str(ROOT/'lastos-subscriptions.py'))
        env = dict(ns, __name__='template')
        exec(r.subscription(src),env)
        user = urlsplit('vless://uuid@92.243.74.67:443?sni=example.org&pbk=key&sid=aa&fp=chrome')
        settings = dict(raw_port=2443,tls_port=19443,hostname='example.org',path='/ws',grpc='svc')
        old = list(ns['transport_links'](user,settings))
        new = list(env['transport_links'](user,settings))
        self.assertEqual(new,[old[0].replace('92.243.74.67:2443','83.141.87.71:443'),*old[1:]])

    def test_raw(self):
        cfg = dict(inbounds=[dict(protocol='vless',port=443,tag='main',settings=dict(clients=[],decryption='none'),
              streamSettings=dict(network='xhttp',security='reality',realitySettings=dict(serverNames=['example.org'])))],
              routing=dict(rules=[dict(inboundTag=['main'],outboundTag='lastos-limit-x')]))
        r.raw(cfg)
        self.assertEqual(cfg['routing']['rules'][0]['inboundTag'],['main','lastvn-tcp'])
        saved = json.dumps(cfg)
        r.raw(cfg)
        self.assertEqual(json.dumps(cfg),saved)
        cfg['inbounds'][1]['settings'] = {'custom':True}
        self.assertRaises(ValueError,r.raw,cfg)

    def test_bindings(self):
        base = n.front.domain.front((ROOT/'portal/front.cfg').read_text())
        shared = n.dedicated.render(base)
        native = n.render_ha(shared)
        for ha,ng in [(shared,None),(base,None),(native,None),
                      (native,n.LISTEN+'\n    listen 19443 ssl;\n    server_name lastvn.ru;')]:
            new,site = r.front(ha,ng,'[::1]',['example.org'])
            routing = r.repair_front(new)
            self.assertNotIn('lv_tcp83 if { req.ssl_sni', routing)
            self.assertIn('use_backend lastvn_ru if',routing)
            self.assertIn('server raw [::1]:2443',new)
            self.assertIn('default_backend existing',new)
            if ng:
                self.assertNotIn(n.LISTEN,site)
                self.assertIn('default_backend lastvn_ru',new)
            if ha==shared:
                self.assertLess(new.index('use_backend lv_tcp83'),new.index('use_backend lastvn_ru'))
                self.assertNotIn('content accept if { dst',new)

    def test_rollback_order(self):
        from unittest.mock import patch
        files = {f:b'data' for f in r.FILES}
        with patch.object(r,'put'), patch.object(r,'system') as syscmd, \
                patch.object(r.time,'sleep'), patch.object(Path,'stat'):
            r.switch(files,False)
            self.assertEqual([x.args[1] for x in syscmd.call_args_list],
                             ['lastvn-subscription','lastvn-front','nginx','xray'])

    def test_existing_profiles(self):
        src = (ROOT/'lastos-subscriptions.py').read_text()
        first = r.subscription(src)
        env = {'__name__':'template','__file__':str(ROOT/'lastos-subscriptions.py')}
        exec(r.repair_subscription(first),env)
        user = urlsplit('vless://uuid@92.243.74.67:443?sni=example.org&pbk=key&sid=aa&fp=chrome')
        settings = dict(raw_port=2443,tls_port=19443,hostname=r.WS_HOST,path='/ws',grpc='svc')
        tcp,ws,grpc = map(urlsplit,env['transport_links'](user,settings))
        self.assertEqual((tcp.hostname,tcp.port,ws.hostname,ws.port,grpc.port),(r.IP,443,r.MAIN,443,443))
        from urllib.parse import parse_qs
        self.assertEqual(grpc.hostname,r.MAIN)
        g = parse_qs(grpc.query)
        self.assertEqual((g['authority'],g['alpn'],g['serviceName']),([r.WS_HOST],['h2'],['svc']))
        q = parse_qs(ws.query)
        self.assertEqual((q['sni'],q['host'],q['alpn']),([r.WS_HOST],[r.WS_HOST],['http/1.1']))
        cfg = dict(inbounds=[dict(tag='lastvn-tls-ws',listen='127.0.0.1',port=16201,protocol='vless',
                                   streamSettings=dict(network='ws',wsSettings=dict(path='/old')))])
        site = env['nginx_transports']('server {\n    listen 19443 ssl;\n    server_name '+r.WS_HOST+';\n    location / { return 404; }\n}',settings)
        cfg['inbounds'].append(dict(tag='lastvn-tls-grpc',listen='127.0.0.1',port=16202,
            protocol='vless',streamSettings=dict(network='grpc',grpcSettings=dict(serviceName='old'))))
        self.assertEqual(r.repair_grpc(cfg,settings,site.replace('/svc/', '/old/')),site)
        self.assertEqual(cfg['inbounds'][1]['streamSettings']['grpcSettings']['serviceName'],'svc')
        self.assertEqual(r.repair_ws(cfg,settings,site.replace('/ws ', '/old ')),site)
        self.assertEqual(cfg['inbounds'][0]['streamSettings']['wsSettings']['path'],'/ws')

    def test_missing_managed_backends(self):
        main = dict(tag='main',port=443,protocol='vless',settings=dict(decryption='none',clients=[]))
        cfg = dict(inbounds=[main],routing=dict(rules=[dict(inboundTag=['main'],user=['a'])]))
        r.ensure_backends(cfg)
        r.ensure_backends(cfg)
        self.assertEqual([i['port'] for i in cfg['inbounds']],[443,16201,16202])
        self.assertEqual(cfg['routing']['rules'][0]['inboundTag'],['main','lastvn-tls-ws','lastvn-tls-grpc'])
        settings = dict(hostname=r.WS_HOST,tls_port=19443,path='/ws-demo',grpc='svc')
        site = 'server {\n    listen 19443 ssl http2;\n    server_name '+r.WS_HOST+';\n}'
        for fix in (r.repair_ws,r.repair_grpc):
            site = fix(cfg,settings,site)
            self.assertEqual(fix(cfg,settings,site),site)
        self.assertIn('127.0.0.1:16202',site)
        cfg['inbounds'][1]['tag']='legacy'
        r.ensure_backends(cfg)
        self.assertEqual(cfg['inbounds'][1]['tag'],'legacy')
        cfg['inbounds'][1]['listen']='0.0.0.0'
        self.assertRaises(ValueError,r.ensure_backends,cfg)
