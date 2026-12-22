import base64
import hashlib
import json
from pathlib import Path
import tempfile
import textwrap
import unittest
from urllib.parse import urlsplit, unquote

import gaming
import gaming443


class AlternateTest(unittest.TestCase):
    def setUp(self):
        self.alt = gaming443.variant(Path(gaming.__file__))
        self.args = (
            {'demo':dict(active=True,token='a'*32)},
            {'demo':dict(port=16190)},
            [dict(protocol='vless',tag='lastos-limit-demo',settings=dict(address='127.0.0.1',port=16190))],
            b'test', 'mock-cert', 'mock-key'
        )

    def test_same_identity_and_route(self):
        a, b = gaming.build(*self.args), self.alt.build(*self.args)
        for key in ('routing','outbounds'):
            self.assertEqual(a[0][key], b[0][key])
        self.assertEqual(a[0]['inbounds'][0] | {'port':443}, b[0]['inbounds'][0])
        self.assertEqual(gaming.PORT, 19460)
        key = hashlib.sha256(('demo\0'+'a'*32).encode()).hexdigest()
        main, alt = [urlsplit(item[1][key]) for item in (a,b)]
        self.assertEqual(main.username,alt.username)
        self.assertEqual(main.query,alt.query)
        self.assertEqual((main.port,alt.port),(19460,443))
        self.assertEqual(unquote(alt.fragment),gaming443.TITLE)
        self.args[1]['demo']['blocked']=True
        self.assertEqual(self.alt.build(*self.args)[1],{})

    def test_subscription(self):
        extra=gaming443.hook(self.alt)
        source=Path(gaming.__file__).resolve().parents[1].joinpath('lastos-subscriptions.py').read_text()
        source=source.replace(self.alt.ANCHOR,self.alt.HOOK+extra+self.alt.ANCHOR)
        self.assertEqual(gaming443.patch(self.alt,source.replace(extra,'')),source)
        self.assertEqual(gaming443.patch(self.alt,source),source)
        with tempfile.TemporaryDirectory() as d:
            paths={}
            for module in (gaming, self.alt):
                path=Path(d)/str(module.PORT)
                path.write_text(json.dumps(module.build(*self.args)[1]))
                paths[str(module.LINKS)]=path
            env=dict(CENTRAL_DE=True,split=None,nick='demo',token='a'*32,
                     Path=paths.__getitem__,base64=base64,json=json,
                     decoded_profiles=lambda data:base64.b64decode(data).decode().splitlines(),
                     profile=base64.b64encode(b'first\nlast'))
            code=textwrap.dedent(gaming.HOOK+extra)
            exec(code,env)
            exec(code,env)
            first,main,alt,last=env['decoded_profiles'](env['profile'])
            self.assertEqual((first,last),('first','last'))
            self.assertEqual((urlsplit(main).port,urlsplit(alt).port),(19460,443))
            paths[str(self.alt.LINKS)].unlink()
            env['profile']=base64.b64encode(b'first\nlast')
            exec(code,env)
            self.assertEqual(env['decoded_profiles'](env['profile']),['first',main,'last'])


if __name__=='__main__':
    unittest.main()
