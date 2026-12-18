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
