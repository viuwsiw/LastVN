"""Offline checks for LastVN extra profiles, without server credentials."""
import base64
import hashlib
import json
from pathlib import Path
import tempfile
import textwrap
import unittest
from urllib.parse import urlsplit, parse_qs, unquote
from uuid import UUID

import gaming_extra as ex
import gaming443


class GamingExtra(unittest.TestCase):
    def setUp(self):
        self.g = ex.variant(Path(__file__).with_name('gaming.py'))
        self.accounts = {'one': dict(active=True,token='a'*32),
                         'two': dict(active=True,token='b'*32)}
        self.limits = {name:dict(port=16105+i) for i,name in enumerate(self.accounts)}
        self.exits = [dict(tag='lastos-limit-'+n, protocol='vless',
                           settings=dict(address='127.0.0.1', port=self.limits[n]['port'],
                                         id=str(UUID(int=1)),encryption='none'))
                      for n in self.accounts]

    def build(self):
        cfg, links = self.g.build(self.accounts,self.limits,self.exits,b'local','cert','key')
        server,links=ex.build(self.g,cfg,links,b'local')
        self.wg=ex.awg(self.g,server,links,b'local')
        return server,links

    def test_links_match_accounts(self):
        cfg, links = self.build()
        hy, = cfg['inbounds']
        self.assertEqual(cfg['route']['rules'][-1]['action'],'reject')
        self.assertEqual(len(links),2)
        for name,account in self.accounts.items():
            ident = hashlib.sha256((name+'\0'+account['token']).encode()).hexdigest()
            a,b = map(urlsplit,links[ident])
            self.assertEqual((unquote(a.fragment),unquote(b.fragment)),(ex.TITLE,ex.WG_TITLE))
            self.assertEqual((a.scheme,b.scheme),('hysteria2','amneziawg'))
            self.assertEqual(a.port,hy['listen_port'])
            self.assertEqual(parse_qs(a.query)['obfs-password'],[hy['obfs']['password']])
            self.assertIn(dict(name=name,password=a.username),hy['users'])
            conf=base64.urlsafe_b64decode(b.netloc+'===').decode()
            self.assertIn('Endpoint = '+self.g.IP+':19463',conf)
            ip=conf.split('Address = ')[1].split('/')[0]
            self.assertEqual(self.wg['Routes'][ip]['Port'],str(self.limits[name]['port']))
            tag = next(r['outbound'] for r in cfg['route']['rules'] if r.get('auth_user')==[name])
            peer = next(o for o in cfg['outbounds'] if o['tag']==tag)
            self.assertEqual(peer['server_port'],self.limits[name]['port'])

    def test_revocation(self):
        cfg,_ = self.build()
        self.limits['two']['blocked'] = True
        self.accounts['one']['token'] = 'c'*32
        new,links = self.build()
        self.assertEqual(len(links),1)
        for before,after in zip(cfg['inbounds'],new['inbounds']):
            self.assertEqual([x['name'] for x in after['users']],['one'])
            self.assertNotIn(after['users'][0],before['users'])
        self.accounts['one']['active'] = False
        with self.assertRaisesRegex(RuntimeError,'NO_ELIGIBLE'):
            self.build()

    def test_subscription(self):
        source=Path(__file__).resolve().parents[1].joinpath('lastos-subscriptions.py').read_text()
        for text in (source,):
            original=text.replace(ex.HOOK,self.g.HOOK+gaming443.hook(self.g))
            self.assertEqual(ex.patch(self.g,original),text)
            self.assertEqual(ex.patch(self.g,text),text)
            compile(text,'subscription','exec')
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'data.json'
            path.write_text(json.dumps(self.build()[1]))
            env=dict(CENTRAL_DE=True,split=None,nick='one',token='a'*32,
                     Path=lambda _:path,base64=base64,json=json,
                     decoded_profiles=lambda data:base64.b64decode(data).decode().splitlines(),
                     profile=base64.b64encode(b'first\nhysteria2://original\nlast'))
            code=textwrap.dedent(ex.HOOK)
            exec(code,env)
            exec(code,env)
            lines=env['decoded_profiles'](env['profile'])
            self.assertEqual(lines[0],'first')
            self.assertEqual(lines[3],'hysteria2://original')
            self.assertEqual(lines[-1],'last')
            self.assertEqual(tuple(unquote(urlsplit(u).fragment) for u in lines[1:3]),(ex.TITLE,ex.WG_TITLE))
            env['profile']=base64.b64encode(b'first\nlast')
            env['token']='b'*32
            exec(code,env)
            self.assertEqual(env['decoded_profiles'](env['profile']),['first','last'])


if __name__=='__main__':
    unittest.main()
