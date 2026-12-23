import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import uuid

import stable_existing as se
import stable_prod as pilot

SOURCE = (Path(__file__).resolve().parents[1]/'lastos-subscriptions.py').read_text()


class Existing(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        cfg = dict(hostname='example.org',path='/ws',tls_port=19443,raw_port=2443,grpc='grpc')
        (root/'settings').write_text(json.dumps(cfg))
        (root/'policy').write_text('{"one":{},"two":{}}')
        self.accounts = {}
        entries = {}
        self.links = {}
        for nick in ['one','two']:
            token = uuid.uuid4().hex
            uid = str(uuid.uuid4())
            self.accounts[token] = nick,uid
            raw = (f'vless://{uid}@92.243.74.67:443?security=reality&type=xhttp&path=/test&mode=packet-up'
                   '&sni=example.org&fp=chrome&pbk=' + base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip('=')
                   + '&sid=abcd&extra=%7B%22xmux%22%3A%7B%22maxConnections%22%3A8%7D%7D#sample')
            (root/token).write_bytes(base64.b64encode(raw.encode()))
            key = hashlib.sha256((nick+'\0'+token).encode()).hexdigest()
            entries[key] = [f'hysteria2://{key}@92.243.74.67:19461/?sni=lastvn.ru&alpn=h3&insecure=0'
                            '&obfs=salamander&obfs-password='+'a'*64+'#Gaming','amneziawg://YWJj#WG']
            self.links[nick] = entries[key]
        (root/'links.json').write_text(json.dumps(entries))
        (root/'external').write_text('trojan://fake@example.org:8443?type=tcp&security=tls&fp=firefox&sni=example.org&alpn=h2,http/1.1#external')
        self.root = root
        token = next(iter(self.accounts))
        src = pilot.patch(SOURCE, token, *self.accounts[token], gaming=True)
        self.src = src.replace('/run/lastvn-salamander',str(root))
        self.load(self.src)
        self.old = {}
        self.expected = {}
        allow = []
        for token,(nick,uid) in self.accounts.items():
            body = self.get(token)[1]
            self.old[token] = body
            digest,payload = se.stable_existing(nick,token,body,cfg,{},uid,pilot.stable_media(nick,token,root))
            self.expected[token] = payload
            allow.append(digest)
        self.load(se.patch(self.src,allow))

    def load(self,src):
        env = dict(__name__='subscriptions')
        exec(src,env)
        env.update(CENTRAL_DE=True,DE_ONLY=True,PROFILES=self.root,TRANSPORTS=self.root/'settings',
                   POLICY=self.root/'policy',EXTERNAL=self.root/'external',
                   counters=lambda n:(0,0,0,0),account_for=lambda t:self.accounts[t][0])
        self.env = env

    def get(self,token,ua='curl',query=''):
        handler = self.env['Handler']
        h = handler.__new__(handler)
        h.path = '/sub/'+token+query
        h.command = 'GET'
        h.headers = {'User-Agent':ua}
        result = []
        h.answer = lambda *a:result.extend(a)
        h.do_GET()
        return result

    def test_description(self):
        for token in self.accounts:
            for ua in ('INCY/3.9.1/Windows','curl'):
                headers = self.get(token,ua)[3]
                values = [v for k,v in headers if k=='profile-description']
                self.assertEqual(len(values),1)
                self.assertEqual(base64.b64decode(values[0].removeprefix('base64:')).decode(),se.DESCRIPTION)
                self.assertIn('announce',dict(headers))
                self.assertIn('subscription-userinfo',dict(headers))
        token = next(iter(self.accounts))
        self.assertEqual(dict(self.get(token,'INCY/1','?format=stable')[3])['profile-description'],se.ENCODED)

    def test_existing(self):
        for token,(nick,uid) in self.accounts.items():
            for platform in ('Windows','iOS','Android'):
                status,body,mime,headers = self.get(token,'INCY/3.9.1/'+platform)
                self.assertEqual((status,body,mime),(200,self.expected[token],'application/json'))
                docs = json.loads(body)
                self.assertEqual(len(docs),9)
                self.assertEqual(docs[-1]['remarks'],'🇩🇪 LastVN | Stable')
                self.assertEqual(docs[-1]['outbounds'][0]['settings']['id'],uid)
                self.assertEqual(docs[2]['type'],'amneziawg')
                self.assertIn('downloadSettings',docs[-3]['outbounds'][0]['streamSettings']['xhttpSettings'])
                for other,(name,ident) in self.accounts.items():
                    if name!=nick:
                        self.assertNotIn(ident.encode(),body)
                self.assertNotIn(token.encode(),body)
            self.assertEqual(se.ordinary(('',self.get(token)[1])),se.ordinary(('',self.old[token])))
            self.assertNotIn(b'Stable',self.get(token,'INCY/1','?format=profile')[1])
        self.assertEqual(self.get(next(iter(self.accounts)),'INCY/1','?format=stable')[0],200)

    def test_fallback(self):
        token = next(iter(self.accounts))
        (self.root/'policy').write_text('{"one":{"blocked":true}}')
        self.assertEqual(se.ordinary(('',self.get(token,'INCY/1')[1])),se.ordinary(('',self.old[token])))
        (self.root/'links.json').unlink()
        self.assertEqual(self.get(token,'INCY/1')[1],self.get(token)[1])

    def test_restore(self):
        sub = self.root/'handler'
        sub.write_bytes(b'old')
        with patch.object(se,'SUB',sub),patch.object(se,'save',sub.write_bytes),patch.object(se,'restart'), \
             patch.object(se,'fetch',side_effect=[('plain',b'old'),'wrong']):
            with self.assertRaisesRegex(RuntimeError,'INCY_MISMATCH'):
                se.activate(b'old',b'new',{'token':(('plain',b'old'),b'json')})
            self.assertEqual(sub.read_bytes(),b'old')

    @unittest.skipUnless(os.getenv('XRAY_BIN'),'set XRAY_BIN to validate Xray profiles')
    def test_xray(self):
        for payload in self.expected.values():
            for doc in json.loads(payload):
                if 'outbounds' in doc:
                    proc = subprocess.run([os.environ['XRAY_BIN'],'run','-test','-c','stdin:'],
                                          input=json.dumps(doc).encode(),capture_output=True,timeout=10)
                    self.assertEqual(proc.returncode,0,proc.stdout)
