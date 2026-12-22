import base64
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

import port_update as p

ROOT=Path(__file__).resolve().parents[1]
SETTINGS=dict(hostname=p.HOST,tls_port=19443,raw_port=2443,path='/ws-test',grpc='grpc-test')
RAW=base64.b64encode(b'vless://test@92.243.74.67:443?type=xhttp&security=reality&sni=sample.test&pbk=example&sid=00&fp=chrome&path=/test')
TOKEN='a'*32


class PortTest(unittest.TestCase):
    def setUp(self):
        self.src=(ROOT/'lastos-subscriptions.py').read_text()
        self.digest=hashlib.sha256(TOKEN.encode()).hexdigest()
        self.env={'__name__':'fixture'}
        exec(p.patch_subscription(self.src,self.digest),self.env)
        self.env.update(CENTRAL_DE=True,DE_ONLY=True)

    def test_locations(self):
        cfg=self.env['nginx_transports']('server {\n    location / { return 404; }\n}',SETTINGS)
        self.assertIn(p.WS,cfg)
        self.assertEqual(p.tune(cfg.replace(p.WS,''),16201),cfg)
        self.assertEqual(p.tune(cfg,16201),cfg)
        self.assertRaises(ValueError,p.tune,cfg.replace('16k','8k'),16201)
        self.assertRaises(ValueError,p.tune,cfg,19449)
        self.assertRaises(ValueError,p.tune,cfg+cfg,16201)

    def test_preserve(self):
        raw=self.env['branded_profile'](RAW,False,SETTINGS)
        out=p.port_variants(raw,SETTINGS)
        self.assertEqual(p.port_variants(out,SETTINGS),out)
        profiles=self.env['decoded_profiles']
        old,new=profiles(raw),profiles(out)
        self.assertEqual(old,new[:-2])
        for before,after in zip((old[0],old[2]),new[-2:]):
            self.assertEqual(urlsplit(after).port,443)
            self.assertEqual(before.split('#')[0].replace(':19443?',':443?'),after.split('#')[0])

    def test_selected_only(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            cfg=root/'settings'
            cfg.write_text(json.dumps(SETTINGS))
            self.env.update(PROFILES=root,TRANSPORTS=cfg,account_for=lambda token:'test',
                            counters=lambda nick:(0,0,0,0),EXTERNAL=root/'unused')
            handler=self.env['Handler']
            for token,n in [(TOKEN,2),('b'*32,0)]:
                (root/token).write_bytes(RAW)
                for suffix in ('?format=profile',''):
                    obj=object.__new__(handler)
                    obj.command="GET"
                    obj.path='/sub/'+token+suffix
                    obj.headers={}
                    with patch.object(obj,'answer') as reply:
                        obj.do_GET()
                        code,body=reply.call_args.args[:2]
                        self.assertEqual(code,200)
                        if suffix:
                            body=base64.b64decode(body)
                        self.assertEqual(body.count((p.HOST+':443?').encode()),n)

    def test_unknown(self):
        self.assertRaises(ValueError,p.patch_subscription,self.src.replace('profile = branded_profile','x = branded_profile'),self.digest)
        self.assertRaises(ValueError,p.patch_subscription,self.src,'bad')
