"""Offline deployment guards. No account secrets or system changes."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import ru_web as w


class Edge(unittest.TestCase):
    def test_scoped(self):
        config = w.dedicated([443,19443])
        self.assertEqual([x['listen'] for x in config['inbounds']],[w.RU]*2)
        self.assertEqual(config['outbounds'][0]['settings'],dict(redirect='[fd42:4c56:72::3]:30443',proxyProtocol=2))
        self.assertIn('BindToDevice=lv-ru6',w.SOCK)
        self.assertIn('IPAddressDeny=any',w.SOCK)
        self.assertIn('127.0.0.1:29444',w.PROXY)
        self.assertNotIn('ssl_certificate',w.VHOST)
        self.assertNotIn('$http_host',w.VHOST)

    def test_shared(self):
        cfg=dict(log={},inbounds=[dict(listen='0.0.0.0',tag='ru-uplink',port=443,
                 protocol='tunnel',settings=dict(allowedNetwork='tcp',rewriteAddress='192.0.2.3',
                 rewritePort=443,followRedirect=False))],outbounds=[dict(tag='nl',protocol='freedom')])
        new=w.shared(cfg)
        self.assertEqual(new['routing']['rules'][0]['domain'],['full:lastvn.ru'])
        self.assertTrue(new['inbounds'][0]['sniffing']['routeOnly'])
        self.assertEqual(new['outbounds'][0]['tag'],'nl')
        self.assertRaises(ValueError,w.shared,new)

    def test_busy(self):
        with patch.object(w,'verify'),patch.object(w,'run',side_effect=['','unknown pid=5,','1']):
            self.assertRaises(ValueError,w.make_ru,{})

    def test_check_origin(self):
        with patch.object(w.sp,'check_output',return_value=b'') as command:
            w.request(None,443,'me',True)
            args=command.call_args.args[0]
            self.assertIn('Origin: https://lastvn.ru',args)
            self.assertIn('--haproxy-protocol',args)
            self.assertNotIn('-k',args)

    def test_rollback(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            state=root/'backup'
            state.mkdir()
            a,b=root/'new',root/'relay'
            a.write_text('nginx')
            b.write_text('changed')
            files={a:'nginx',b:'patched'}
            with patch.multiple(w,STATE=state,RELAY=b), patch.object(w,'system'),patch.object(w,'nginx'):
                self.assertRaises(ValueError,w.undo,'ru',files,{b:'original'})
                self.assertEqual(b.read_text(),'changed')
                b.write_text('patched')
                w.undo('ru',files,{b:'original'})
                self.assertFalse(a.exists())
                self.assertEqual(b.read_text(),'original')

    def test_bot_approval(self):
        with patch.object(w.http.client,'HTTPSConnection') as factory:
            conn=factory.return_value
            reply=conn.getresponse.return_value
            reply.status=200
            reply.headers.get_content_type.return_value='application/json'
            reply.read.return_value=b'{"state":"expired"}'
            w.verify_login(b'approval_begin approval_poll')
            method,path,body,headers=conn.request.call_args.args
            self.assertEqual((method,path),('POST','/account/'))
            self.assertEqual(json.loads(body)['op'],'approval_poll')
            self.assertEqual(len(json.loads(body)['request']),32)
            self.assertTrue(headers['Cookie'].startswith('__Host-lastvn_request='))
            conn.close.assert_called_once()

    def test_wrong_approval(self):
        for response in [(404,'text/html',b''),(200,'application/json',b'{"state":"wait"}')]:
            with patch.object(w,'edge_get',return_value=response):
                self.assertRaises(ValueError,w.verify_login,b'approval_begin approval_poll')

    def test_legacy_callback(self):
        with patch.object(w,'edge_get',return_value=(303,'text/html',b'')) as get:
            w.verify_login(b'telegram_begin')
            get.assert_called_once_with('/auth/telegram/callback','text/html')
            get.return_value=(404,'text/html',b'')
            self.assertRaises(ValueError,w.verify_login,b'telegram_begin')
