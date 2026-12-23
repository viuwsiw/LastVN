import base64
import json
from pathlib import Path
import tempfile
import unittest
from uuid import uuid4

import dns_prod
import stable_prod as stable


class Stable(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.token, self.other, self.uid = uuid4().hex, uuid4().hex, str(uuid4())
        for token in (self.token, self.other):
            (root/token).write_bytes(base64.b64encode(f'vless://{self.uid}@example.org:443'.encode()))
        self.cfg = dict(hostname='example.org', tls_port=19443, path='/ws', hysteria_port=2443,
                        hysteria_auth='fixture-only')
        (root/'settings').write_text(json.dumps(self.cfg))
        (root/'policy').write_text('{"pilot":{}}')
        self.source = (Path(__file__).resolve().parents[1]/'lastos-subscriptions.py').read_text()
        self.env = dict(__name__='subscriptions')
        src = stable.patch(dns_prod.patch(self.source), self.token, 'pilot', self.uid)
        self.assertNotIn(self.token, src)
        exec(src, self.env)
        self.env.update(CENTRAL_DE=True, DE_ONLY=True, POLICY=root/'policy', PROFILES=root,
                        TRANSPORTS=root/'settings', account_for=lambda t:'pilot', counters=lambda n:(0,0,0,0))

    def get(self, token, query='stable'):
        cls = self.env['Handler']
        h = cls.__new__(cls)
        h.path = '/sub/'+token+'?format='+query
        h.command = 'GET'
        h.headers = {}
        response = []
        h.answer = lambda *a: response.extend(a)
        h.do_GET()
        return response

    def test_feed(self):
        status, body, mime, headers = self.get(self.token)
        self.assertEqual((status,mime),(200,'application/json'))
        doc = json.loads(body)
        self.assertEqual(doc,stable.lastvn_stable(self.uid,self.cfg))
        self.assertNotIn(self.token.encode(),body)
        self.assertEqual([o['protocol'] for o in doc['outbounds']],['vless','vless'])
        self.assertEqual(self.get(self.token,'doh')[0],200)

    def test_denied(self):
        self.assertEqual(self.get(self.other)[0],404)
        self.assertEqual(self.get(self.token,'stable&format=profile')[0],404)
        self.env['POLICY'].write_text('{"pilot":{"blocked":true}}')
        self.assertEqual(self.get(self.token)[0],403)
        self.env['POLICY'].write_text('{}')
        self.assertEqual(self.get(self.token)[0],503)

    def test_once(self):
        patched = stable.patch(self.source,self.token,'pilot',self.uid)
        with self.assertRaises(RuntimeError):
            stable.patch(patched,self.token,'pilot',self.uid)

    def test_owner(self):
        doc = stable.lastvn_stable(self.uid,self.cfg)
        nodes = [dict(tag=tag,protocol='vless',port=o['settings']['port'],streamSettings=o['streamSettings'],
                      settings=dict(clients=[dict(id=self.uid,email='pilot')]))
                 for tag,o in zip(['lastvn-tls-ws','lastvn-hysteria'],doc['outbounds'])]
        stable.validate(dict(inbounds=nodes),'pilot',doc)
        nodes[1]['settings']['clients'].clear()
        with self.assertRaisesRegex(RuntimeError,'OWNER_MISMATCH'):
            stable.validate(dict(inbounds=nodes),'pilot',doc)

    def test_restore_if_wrong_json(self):
        from unittest.mock import patch
        sub = self.env['PROFILES']/'handler'
        sub.write_bytes(b'old')
        with patch.object(stable,'SUB',sub), patch.object(stable,'save',sub.write_bytes), \
             patch.object(stable,'restart') as restart, \
             patch.object(stable,'request',side_effect=[b'normal',b'{}',b'normal']):
            with self.assertRaisesRegex(RuntimeError,'STABLE_MISMATCH'):
                stable.activate(b'old',b'new',self.token,b'normal',{'remarks':'Stable'})
            self.assertEqual(restart.call_count,2)
            self.assertEqual(sub.read_bytes(),b'old')

    def test_salamander_feed(self):
        import hashlib
        import os
        root = self.env['PROFILES']
        key = hashlib.sha256(('pilot\0'+self.token).encode()).hexdigest()
        link = ('hysteria2://'+'a'*64+'@92.243.74.67:19461/?sni=lastvn.ru&alpn=h3'
                '&insecure=0&obfs=salamander&obfs-password='+'b'*64)
        path = root/'links.json'
        path.write_text(json.dumps({key:[link,'amneziawg://unused']}))
        src = stable.patch(self.source,self.token,'pilot',self.uid,gaming=True)
        env = dict(__name__='subscriptions')
        exec(src,env)
        for k in ('CENTRAL_DE','POLICY','PROFILES','TRANSPORTS','account_for','counters'):
            env[k] = self.env[k]
        env['stable_media'].__defaults__ = (root,)
        self.env = env
        self.assertEqual(self.get(self.other)[0],404)
        status,body,mime,headers = self.get(self.token)
        self.assertEqual(status,200)
        media = json.loads(body)['outbounds'][1]
        self.assertEqual(media['protocol'],'hysteria')
        self.assertEqual(media['streamSettings']['hysteriaSettings']['auth'],'a'*64)
        self.assertNotIn(b'fixture-only',body)
        self.assertNotIn(b'amneziawg',body)
        os.utime(path,(1,1))
        self.assertEqual(self.get(self.token)[0],503)
        path.write_text(json.dumps({key:[link.replace('insecure=0','insecure=1')]}))
        self.assertEqual(self.get(self.token)[0],503)
        path.write_text('{}')
        self.assertEqual(self.get(self.token)[0],503)

    def test_gaming_meter(self):
        from gaming_extra import build
        from types import SimpleNamespace
        g = SimpleNamespace(IP='92.243.74.67', HOST='lastvn.ru')
        tag = 'lastos-limit-pilot'
        inbound = dict(settings=dict(clients=[dict(email='pilot',auth='abc')]),
                       streamSettings=dict(tlsSettings=dict(certificates=[dict(certificate=[],key=[])])))
        meter = dict(tag=tag,settings=dict(address='127.0.0.1',port=12345,id=self.uid))
        server,links = build(g,dict(inbounds=[inbound],outbounds=[meter]),{'f'*64:'hy2://abc@host'},bytes(32))
        hy = server['inbounds'][0]
        media = dict(settings=dict(address=g.IP,port=19461),streamSettings=dict(
            hysteriaSettings=dict(auth=hy['users'][0]['password']),finalmask=dict(udp=[dict(settings=hy['obfs'])])))
        stable.validate_gaming(server,media,'pilot',dict(port=12345))
        with self.assertRaisesRegex(RuntimeError,'METER_MISMATCH'):
            stable.validate_gaming(server,media,'pilot',dict(port=12346))
        with self.assertRaisesRegex(RuntimeError,'OWNER_MISMATCH'):
            stable.validate_gaming(server,media,'other',dict(port=12345))
