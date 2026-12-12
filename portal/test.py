import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import json
import portal as a
import install


class Tests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        a.DATA=Path(tmp.name)
        a.SNAP=a.DATA/'data'
        self.token='a'*32
        a.SNAP.write_text(json.dumps({'old':dict(active=True,token=self.token,used=1,uploaded=3,quota=0,rate=0)}))
        a.init()
        self.db=a.connect()
        self.addCleanup(self.db.close)
        self.sent=[]
        mock=patch.object(a,'send',lambda *args:self.sent.append(args))
        mock.start()
        self.addCleanup(mock.stop)
        self.sid=''
        self.pw='test-password'
        self.mail='test@example.org'

    def api(self,op,**args):
        result,key=a.run(self.db,dict(op=op,**args),self.sid,'test')
        if key is not None:
            self.sid=key
        return result

    def begin(self):
        self.api('activate',login='old',password='1111',next=self.pw,link=a.SUB+self.token)

    def test_existing(self):
        self.assertEqual(self.api('login',login='old',password='1111')['screen'],'activate')
        self.assertEqual(self.api('me')['screen'],'login')
        self.assertRaises(a.Problem,self.api,'activate',login='old',password='1111',next=self.pw,link=a.SUB+'b'*32)
        self.api('reset',login='old')
        self.assertFalse(self.sent)
        self.begin()
        self.assertEqual(self.api('me')['url'],a.SUB+self.token)
        self.assertRaises(a.Problem,self.begin)
        self.assertRaises(a.Problem,self.api,'login',login='old',password='1111')
        a.SNAP.write_text('{}')
        self.assertNotIn('url',self.api('me'))

    def test_legacy_mail(self):
        self.begin()
        form=dict(email=self.mail,password=self.pw)
        r=self.api('bind',**form)
        self.api('bind',**form,challenge=r['challenge'],code=self.sent[-1][-1])
        self.assertEqual(self.api('me')['email'],self.mail)
        self.api('logout')
        self.api('reset',login='old')
        self.assertEqual(self.sent[-1][1],'reset')

    def test_signup(self):
        form=dict(login='new',email=self.mail,password=self.pw)
        r=self.api('register',**form)
        self.assertEqual(self.api('me')['screen'],'login')
        self.api('register',**form,challenge=r['challenge'],code=self.sent[-1][-1])
        self.assertNotIn('url',self.api('me'))
        sid=self.sid
        r=self.api('reset',login='new')
        reset=dict(login='new',challenge=r['challenge'],code=self.sent[-1][-1],next='updated-pass')
        self.api('reset',**reset)
        self.assertRaises(a.Problem,self.api,'reset',**reset)
        self.sid=sid
        self.assertEqual(self.api('me')['screen'],'login')
        self.api('login',login='new',password='updated-pass')
        self.assertEqual(self.api('me')['login'],'new')

    def test_attempts(self):
        form=dict(login='new',email=self.mail,password=self.pw)
        r=self.api('register',**form)
        for _ in range(5):
            self.assertRaises(a.Problem,self.api,'register',**form,challenge=r['challenge'],code='invalid')
        self.assertRaises(a.Problem,self.api,'register',**form,challenge=r['challenge'],code=self.sent[-1][-1])

    def test_expiry(self):
        form=dict(login='new',email=self.mail,password=self.pw)
        r=self.api('register',**form)
        with self.db:
            self.db.execute('UPDATE challenges SET expires=0')
        self.assertRaises(a.Problem,self.api,'register',**form,challenge=r['challenge'],code=self.sent[-1][-1])

    def test_rotation(self):
        self.begin()
        a.SNAP.write_text(a.SNAP.read_text().replace(self.token,'c'*32))
        self.assertNotIn('url',self.api('me'))

    def test_card(self):
        s=install.patch(Path('../lastos-subscriptions.py').read_text())
        env={'__name__':'fixture'}
        exec(s,env)
        env.update(CENTRAL_DE=True,DE_ONLY=True)
        self.assertIn('Моя подписка',env['card']('old',1,2,3,'/sub/test').decode())

    def test_site(self):
        site=install.nginx('server {\n    location = / { return 200 "old"; }\n    location / { return 404; }\n}')
        self.assertIn('location = /account/',site)
        self.assertIn('return 404',site)


if __name__=='__main__':
    unittest.main()
