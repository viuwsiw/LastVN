import base64
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

import dns_incy
import dns_prod as d

SOURCE = (Path(__file__).resolve().parents[1]/'lastos-subscriptions.py').read_text()


class Production(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.cfg = dict(hostname='lastvn.ru', tls_port=443, path='/ws')
        (root/'settings').write_text(json.dumps(self.cfg))
        (root/'policy').write_text('{}')
        self.accounts = {}
        for nick in ['alice','bob']:
            token, uid = uuid4().hex, str(uuid4())
            self.accounts[token] = nick, uid
            (root/token).write_bytes(base64.b64encode(f'vless://{uid}@example.org:443'.encode()))
        self.env = dict(__name__='subscriptions')
        exec(d.patch(SOURCE),self.env)
        self.env.update(CENTRAL_DE=True, POLICY=root/'policy', PROFILES=root,
                        TRANSPORTS=root/'settings', account_for=lambda t:self.accounts.get(t,(None,))[0],
                        counters=lambda n:(0,0,0,0))

    def get(self, token, query='?format=doh'):
        cls = self.env['Handler']
        h = cls.__new__(cls)
        h.path = '/sub/'+token+query
        h.command = 'GET'
        h.headers = {}
        response = []
        h.answer = lambda *a: response.extend(a)
        h.do_GET()
        return response

    def test_isolation(self):
        for token,(nick,uid) in self.accounts.items():
            status, body, mime, headers = self.get(token)
            self.assertEqual((status,mime),(200,'application/json'))
            self.assertEqual(json.loads(body),dns_incy.profile(uid,self.cfg))
            self.assertNotIn(token.encode(),body)
        self.assertEqual(self.get('f'*32)[0],404)
        self.assertEqual(self.get(token,'?format=doh&format=profile')[0],404)
        self.env['POLICY'].write_text(json.dumps({nick:dict(blocked=True)}))
        self.assertEqual(self.get(token)[0],403)

    def test_fail_closed(self):
        with self.assertRaises(RuntimeError):
            d.patch(d.patch(SOURCE))
        with self.assertRaises(RuntimeError):
            d.patch(SOURCE.replace(d.ANCHOR,''))
        with patch.object(d,'request',return_value=b'changed'):
            with self.assertRaisesRegex(RuntimeError,'NORMAL_FEED_CHANGED'):
                d.verify('abc',b'old',{})

    def test_live_socket(self):
        import socketserver
        import threading
        root = self.env['PROFILES']
        token, (_, uid) = next(iter(self.accounts.items()))
        self.env.update(branded_profile=lambda profile,*args:profile, EXTERNAL=root/'extra')
        path = str(root/'test.sock')
        with patch.object(d,'SOCK',path), socketserver.UnixStreamServer(path,self.env['Handler']) as server:
            thread = threading.Thread(target=server.serve_forever,args=(.01,),daemon=True)
            thread.start()
            try:
                baseline = d.request(token)
                self.assertIn(b'vless://',baseline)
                d.verify(token,baseline,dns_incy.profile(uid,self.cfg))
            finally:
                server.shutdown()
                thread.join()

    def test_rollback_on_failure(self):
        from contextlib import ExitStack
        root = self.env['PROFILES']
        sub = root/'sub.py'
        sub.write_text(SOURCE)
        token = next(iter(self.accounts))
        tokens = root/'tokens'
        tokens.write_text('mama_test '+token)
        paths = {'/etc/lastvn-central-de':sub,'/usr/local/etc/xray/lastvn.tokens':tokens,
                 '/var/www/lastvn/sub':root,'/etc/lastos-transports.json':root/'settings'}
        import os
        oldmask = os.umask(0o077)
        self.addCleanup(os.umask,oldmask)
        with ExitStack() as stack:
            stack.enter_context(patch.object(d,'SUB',sub))
            stack.enter_context(patch.object(d,'ROOT',root/'backup'))
            stack.enter_context(patch.object(d,'Path',side_effect=lambda p:paths.get(p,Path(p))))
            stack.enter_context(patch.object(d,'open',return_value=stack.enter_context((root/'lock').open('a'))))
            stack.enter_context(patch.object(d.sys,'argv',['test','apply']))
            stack.enter_context(patch.object(d.os,'getuid',return_value=0))
            stack.enter_context(patch.object(d.os,'chown'))
            stack.enter_context(patch.object(d.sp,'run'))
            stack.enter_context(patch.object(d,'request',return_value=b'vless://test'))
            stack.enter_context(patch.object(d,'verify',side_effect=RuntimeError('test error')))
            stack.enter_context(patch.object(d,'require',side_effect=lambda ok,msg: self.assertTrue(ok or msg in ('UNSAFE_HANDLER','UNSAFE_BACKUP'),msg)))
            reboot = stack.enter_context(patch.object(d,'restart'))
            with self.assertRaisesRegex(RuntimeError,'test error'):
                d.deploy()
            self.assertEqual(reboot.call_count,2)
            self.assertEqual(sub.read_text(),SOURCE)
