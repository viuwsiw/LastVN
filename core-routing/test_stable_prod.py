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
