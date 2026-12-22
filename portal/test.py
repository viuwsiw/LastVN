import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import json
import portal as a
import install


class DeliveryTests(unittest.TestCase):
    def test_status(self):
        with patch.dict(a.health.results, {'de':(True,a.time.monotonic()),'ru':(True,a.time.monotonic()-90)}):
            self.assertEqual(a.health.snapshot(),{'de':True,'ru':None,'mail':None})

    def test_health_transport(self):
        with patch.object(a.delivery,'config',return_value={'postbox':{'sender':'a','key_id':'b','secret':'c'}}),patch('socket.create_connection') as tcp,patch('ssl.create_default_context'):
            self.assertTrue(a.health.configured_mail())
            tcp.assert_called_once_with(('postbox.cloud.yandex.net',443),timeout=3,source_address=None)
        with patch.object(a.delivery,'config',side_effect=FileNotFoundError):
            self.assertFalse(a.health.configured_mail())

    def test_health_independent(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(a,'DATA',Path(tmp)):
            self.assertNotIn('auth',a.public_status({}))
            self.assertFalse(a.public_status({'detail':'auth'})['auth'])
            self.assertFalse((Path(tmp)/'accounts.db').exists())
            a.init()
            self.assertTrue(a.public_status({'detail':'auth'})['auth'])

    def test_mail_ports(self):
        with patch('socket.create_connection',side_effect=TimeoutError) as connect:
            self.assertFalse(a.health.mail_available())
            self.assertEqual([x.args[0][1] for x in connect.call_args_list],[465,587])
        with patch('socket.create_connection') as connect:
            self.assertTrue(a.health.mail_available())
            connect.assert_called_once_with(('smtp.yandex.ru',465),timeout=3,source_address=None)

    def test_tls_retry(self):
        with patch('smtplib.SMTP_SSL',side_effect=TimeoutError),patch('smtplib.SMTP') as plain:
            with a.delivery.authenticated(dict(mail='test',password='fake')):
                pass
            plain.return_value.starttls.assert_called_once()
            plain.return_value.login.assert_called_once_with('test','fake')
            self.assertEqual(plain.call_args.args[1],587)

    def test_postbox(self):
        msg=a.EmailMessage()
        msg['Subject']='Test'
        msg.set_content('example')
        with patch('http.client.HTTPSConnection') as conn:
            response=conn.return_value.getresponse.return_value
            response.status=200
            response.read.return_value=b'{"MessageId":"test"}'
            a.delivery.postbox(dict(sender='test@example.org',key_id='id',secret='fake'),'user@example.org',msg)
            self.assertEqual(conn.call_args.args,('postbox.cloud.yandex.net',443))
            args=conn.return_value.request.call_args.args
            self.assertEqual(json.loads(args[2])['Destination']['ToAddresses'],['user@example.org'])
            self.assertIn('ru-central1/ses/aws4_request',args[3]['Authorization'])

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

    def test_question(self):
        form=dict(reply='reader@example.org',topic='Подписка',question='Как перенести подписку?')
        with patch.object(a.delivery,'config',return_value={'mail':'admin@example.org'}),patch.object(a.delivery,'deliver') as mail:
            result=self.api('question',**form)
            self.assertTrue(result['sent'])
            msg,target,_=mail.call_args.args
            self.assertEqual(target,'admin@example.org')
            self.assertEqual(msg['Reply-To'],form['reply'])
            for bad in [dict(reply='x@example.org\nBcc: spam@example.org'),dict(topic='unknown'),dict(question=a.SUB+self.token)]:
                self.assertRaises(a.Problem,self.api,'question',**{**form,**bad})
            mail.assert_called_once()

    def test_question_failure(self):
        with patch.object(a,'send_question',side_effect=TimeoutError):
            self.assertRaises(a.Problem,self.api,'question',reply='test@example.org',topic='Другое',question='Вопрос')

    def telegram(self):
        for attr,value in [('token','test'),('username','example_bot'),('OWNER',a.DATA/'owner')]:
            p=patch.object(a.tg,attr,value)
            p.start()
            self.addCleanup(p.stop)
        a.tg.OWNER.write_text('123')

    def test_tg_user(self):
        self.telegram()
        code=a.tg.issue(a,self.db,456)
        self.assertRaises(a.Problem,self.api,'tgregister',login='user',password=self.pw,code=code)
        self.begin()
        self.api('tgbind',password=self.pw,code=code)
        self.assertTrue(self.api('me')['telegram'])
        self.assertEqual(self.api('me')['url'],a.SUB+self.token)
        self.assertRaises(a.Problem,self.api,'admin')
        self.assertRaises(a.Problem,self.api,'tgregister',login='other',password=self.pw,code=code)
        self.assertRaises(a.Problem,self.api,'tgregister',login='other',password=self.pw,code=a.tg.issue(a,self.db,456))
        self.assertRaises(a.Problem,self.api,'tgregister',login='other',password=self.pw,code=a.tg.issue(a,self.db,123))
        self.assertRaises(a.Problem,self.api,'tgregister',login='mama_test',password=self.pw,code=code)
        self.assertRaises(a.Problem,self.api,'tgbind',password=self.pw,code=a.tg.issue(a,self.db,789))
        self.assertRaises(a.Problem,self.api,'admin')
        with patch.object(a.tg,'call') as call:
            msg=dict(chat=dict(type='group',id=789),text='/start',**{'from':dict(id=789)})
            a.tg.handle(a,self.db,dict(message=msg))
            call.assert_not_called()
            msg['chat']['type']='private'
            a.tg.handle(a,self.db,dict(message=msg))
            self.assertNotIn('CPU',call.call_args.kwargs['text'])

    def test_admin(self):
        self.telegram()
        a.SNAP.write_text(a.SNAP.read_text().replace('old','mama_test'))
        self.assertRaises(a.Problem,self.api,'activate',login='mama_test',password='1111',next=self.pw,link=a.SUB+self.token)
        with self.db:
            self.db.execute("INSERT INTO users(name,salt,pw,binding) VALUES('mama_test',?,?,?)",
                            (*a.new_password(self.pw),a.digest(self.token)))
        self.api('login',login='mama_test',password=self.pw)
        self.assertRaises(a.Problem,self.api,'admin')
        self.assertRaises(a.Problem,self.api,'tgbind',password=self.pw,code=a.tg.issue(a,self.db,456))
        self.api('tgbind',password=self.pw,code=a.tg.issue(a,self.db,123))
        self.assertTrue(self.api('me')['admin'])
        self.assertEqual(self.api('admin')['total'],1)
        self.assertTrue(self.api('visits',action='on')['enabled'])
        self.assertFalse(self.api('visits',action='off')['enabled'])
        self.assertNotIn(self.token,json.dumps(self.api('admin')))
        with patch.object(a.tg,'call') as call:
            msg=dict(chat=dict(type='private',id=123),text='/start',**{'from':dict(id=123)})
            a.tg.handle(a,self.db,dict(message=msg))
            self.assertIn('CPU',call.call_args.kwargs['text'])
            for action,expected in [('/admin','🌐 Сайт'),('/web','Визитов всего')]:
                a.tg.handle(a,self.db,dict(message=dict(msg,text=action)))
                self.assertIn(expected,str(call.call_args.kwargs))
            for uid in (123,456):
                cb=dict(id='test',data='web:0',message=dict(chat=dict(type='private',id=uid)),**{'from':dict(id=uid)})
                a.tg.handle(a,self.db,dict(callback_query=cb))
                self.assertEqual('mama_test' in call.call_args.kwargs['text'],uid==123)
                if uid==123:
                    self.assertTrue(call.call_args.kwargs['protect_content'])
        self.api('logout')
        self.api('login',login='mama_test',password=self.pw)
        self.assertRaises(a.Problem,self.api,'admin')
        self.api('tgunlock',code=a.tg.issue(a,self.db,123))
        self.assertTrue(self.api('me')['admin'])
        a.SNAP.write_text('{}')
        self.assertRaises(a.Problem,self.api,'admin')

    def test_metrics(self):
        text = 'lastvn_sample_timestamp_seconds 100\nlastvn_connections{port="16100"} 12\n'
        text += ''.join('lastvn_bps{port="16100",direction="'+d+'"} 4.0\n' for d in ['upload','download'])
        self.assertEqual(a.monitor.qos(text,101),dict(active=1,connected=1,connections=12))
        self.assertEqual(a.monitor.qos(text,121),{})

    def test_missing_subscription_snapshot(self):
        self.begin()
        a.SNAP.unlink()
        profile=self.api('me')
        self.assertEqual(profile['login'],'old')
        self.assertTrue(profile['subscription_unavailable'])
        self.assertNotIn('url',profile)
        self.assertNotIn('admin',profile)
        self.api('logout_all')
        self.assertEqual(self.api('me')['screen'],'login')

    def test_reset_mixed_case_legacy(self):
        from recovery_check import binding
        self.begin()
        self.assertEqual(binding(self.db,'old'),'EMAIL_NOT_BOUND')
        with self.db:
            self.db.execute('UPDATE users SET mail=? WHERE name=?',(self.mail.upper(),'old'))
        self.api('logout')
        missing=self.api('reset',login='absent@example.org')
        self.assertFalse(self.sent)
        result=self.api('reset',login=self.mail)
        self.assertEqual(binding(self.db,self.mail),'EMAIL_BOUND ACTIVE_RESET')
        self.assertEqual(missing['message'],result['message'])
        self.assertEqual(self.sent[0][:2],(self.mail.upper(),'reset'))
        self.api('reset',login=self.mail,challenge=result['challenge'],code=self.sent[0][2],next='updated-pass')

    def test_busy_without_spawning_extra_threads(self):
        from unittest.mock import Mock
        with a.Server(str(a.DATA/'test.sock'), a.Handler) as server:
            server.workers=Mock()
            server.workers.acquire.return_value=False
            req=Mock()
            server.process_request(req,None)
            self.assertIn(b'503 Service Unavailable',req.sendall.call_args.args[0])
            req.close.assert_called_once()
            server.workers.release.assert_not_called()

    def test_login_mail(self):
        self.begin()
        with self.db:
            self.db.execute('UPDATE users SET mail=? WHERE name=?',(self.mail,'old'))
        self.api('logout')
        for address in ['other@example.org',self.mail]:
            with self.assertRaisesRegex(a.Problem,a.DENIED):
                self.api('login',login=address,password='incorrect')
        self.api('login',login='  '+self.mail.upper()+' ',password=self.pw)
        self.assertEqual(self.api('me')['login'],'old')
        self.assertFalse(self.sent)

    def test_all_sessions(self):
        self.begin()
        first=self.sid
        with self.db:
            self.db.execute("INSERT INTO users VALUES('separate',NULL,NULL,NULL,NULL)")
            _,other=a.session(self.db,'separate')
            self.db.execute('INSERT INTO tg_admin VALUES(?,?,?)',(a.digest(first),123,9999999999))
        self.sid=''
        self.assertRaises(a.Problem,self.api,'logout_all',login='old')
        self.api('login',login='old',password=self.pw)
        second=self.sid
        self.api('logout_all',login='separate')
        for self.sid in (first,second):
            self.assertEqual(self.api('session')['remaining'],0)
            self.assertEqual(self.api('me')['screen'],'login')
        self.assertFalse(self.db.execute('SELECT 1 FROM tg_admin').fetchone())
        self.sid=other
        self.assertGreater(self.api('session')['remaining'],0)

    def test_bot_logout(self):
        self.begin()
        with self.db:
            self.db.execute("INSERT INTO telegram VALUES('old',456)")
        with patch.object(a.tg,'call') as call:
            msg={'from':{'id':456},'chat':{'type':'group','id':456},'text':'/logout_all'}
            a.tg.handle(a,self.db,dict(message=msg))
            call.assert_not_called()
            self.assertGreater(self.api('session')['remaining'],0)
            msg['chat']['type']='private'
            a.tg.handle(a,self.db,dict(message=msg))
            self.assertGreater(self.api('session')['remaining'],0)
            self.assertIn('Завершить все сеансы',call.call_args.kwargs['text'])
            cb = dict(id='test',data='logout_confirm',message=msg,**{'from':dict(id=456)})
            a.tg.handle(a,self.db,dict(callback_query=cb))
            self.assertEqual(self.api('session')['remaining'],0)
            self.assertIn('завершены',call.call_args.kwargs['text'])

    def test_existing(self):
        self.assertEqual(self.api('login',login='old',password='1111')['screen'],'activate')
        self.assertEqual(self.api('me')['screen'],'login')
        self.assertRaises(a.Problem,self.api,'activate',login='old',password='1111',next=self.pw,link=a.SUB+'b'*32)
        self.api('reset',login='old')
        self.assertFalse(self.sent)
        self.begin()
        self.assertEqual(self.api('me')['url'],a.SUB+self.token)
        self.assertRaises(a.Problem,self.begin)
        self.api('logout')
        self.assertEqual(self.api('login',login='old',password='1111')['screen'],'activate')
        self.assertEqual(self.api('me')['screen'],'login')
        self.assertRaises(a.Problem,self.begin)
        self.api('login',login='old',password=self.pw)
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

    def test_closed_signup_and_recovery(self):
        self.assertRaises(a.Problem,self.api,'register',login='new',email=self.mail,password=self.pw)
        self.assertFalse(self.sent)
        self.begin()
        form=dict(email=self.mail,password=self.pw)
        r=self.api('bind',**form)
        self.assertFalse(self.api('me').get('email'))
        self.api('bind',**form,challenge=r['challenge'],code=self.sent[-1][-1])
        self.assertEqual(self.api('me')['email'],self.mail)
        sid=self.sid
        r=self.api('reset',login='old')
        reset=dict(login='old',challenge=r['challenge'],code=self.sent[-1][-1],next='updated-pass')
        self.api('reset',**reset)
        self.assertRaises(a.Problem,self.api,'reset',**reset)
        self.sid=sid
        self.assertEqual(self.api('me')['screen'],'login')
        self.api('login',login='old',password='updated-pass')
        self.assertEqual(self.api('me')['login'],'old')

    def test_attempts(self):
        self.begin()
        form=dict(email=self.mail,password=self.pw)
        r=self.api('bind',**form)
        for _ in range(5):
            self.assertRaises(a.Problem,self.api,'bind',**form,challenge=r['challenge'],code='invalid')
        self.assertRaises(a.Problem,self.api,'bind',**form,challenge=r['challenge'],code=self.sent[-1][-1])

    def test_expiry(self):
        self.begin()
        form=dict(email=self.mail,password=self.pw)
        r=self.api('bind',**form)
        with self.db:
            self.db.execute('UPDATE challenges SET expires=0')
        self.assertRaises(a.Problem,self.api,'bind',**form,challenge=r['challenge'],code=self.sent[-1][-1])

    def test_rotation(self):
        self.begin()
        a.SNAP.write_text(a.SNAP.read_text().replace(self.token,'c'*32))
        self.assertNotIn('url',self.api('me'))

    def test_card(self):
        s=install.patch(Path('../lastos-subscriptions.py').read_text())
        self.assertEqual(install.upgrade(s),s)
        env={'__name__':'fixture'}
        exec(s,env)
        env.update(CENTRAL_DE=True,DE_ONLY=True)
        import base64
        for split in (False,'split'):
            meta=dict(env['app_metadata']('x'*64,123,456,789,uploaded=456,ru_split=split))
            notice=base64.b64decode(meta['announce'][7:]).decode()
            self.assertLessEqual(len(notice),200)
            for key,link in [('support-url','https://lastvn.ru/'),('profile-web-page-url','https://lastvn.ru/')]:
                self.assertEqual(meta[key],link)
                self.assertIn(link,notice)
            self.assertNotIn('sslip.io',notice)
            self.assertEqual(notice.count('https://lastvn.ru/'),1)
        card=env['card']('old',1,2,3,'/sub/test').decode()
        self.assertIn('Моя подписка',card)
        self.assertNotIn('href="https://92-243-74-67.sslip.io/"',card)
        self.assertIn('href="https://lastvn.ru/"',card)

    def test_mail_feedback(self):
        self.begin()
        form=dict(email=self.mail,password=self.pw)
        r=self.api('bind',**form)
        self.assertEqual(r['message'],'Код отправлен на почту')
        code=self.sent[-1][-1]
        with self.db:
            self.db.execute('DELETE FROM limits')
        with patch.object(a,'send',side_effect=TimeoutError):
            self.assertRaisesRegex(a.Problem,'Сервис авторизации не отвечает',self.api,'bind',**form)
        self.api('bind',**form,challenge=r['challenge'],code=code)

    def test_connections(self):
        self.assertRaises(a.Problem,self.api,'visits',action='on')
        self.assertRaises(a.Problem,self.api,'share_connection',consent='yes')
        from unittest.mock import Mock
        reader=Mock()
        reader.get.return_value={'country':{'iso_code':'DE','names':{'ru':'Германия'}},'city':{'names':{'en':'Frankfurt'}}}
        with patch.object(a.visits,'reader',reader):
            def hit(**data):
                return a.run(self.db,data,'','::ffff:92.243.74.67','Demo UA')[0]
            self.assertEqual(hit(op='connection',ip='1.2.3.4')['ip'],'92.243.74.67')
            self.assertRaises(a.Problem,hit,op='share_connection',consent='yes')
            self.assertFalse(a.visits.describe('127.0.0.1')['ip'])
            self.assertEqual(a.visits.describe('2606:4700:4700::1111')['cc'],'DE')
            self.assertFalse(a.visits.admin(self.db,{},a.check)['rows'])
            a.visits.admin(self.db,{'action':'on'},a.check)
            self.assertRaises(a.Problem,hit,op='share_connection')
            hit(op='share_connection',model='Pixel',device='Android',consent='yes',ua='wrong')
            row=a.visits.admin(self.db,{},a.check)['rows'][0]
            self.assertEqual((row['ua'],row['country'],row['city'],row['model']),('Demo UA','Германия','Frankfurt','Pixel'))
            with patch.object(a.visits.time,'time',return_value=row['ts']+7*86400+1):
                self.assertFalse(a.visits.admin(self.db,{},a.check)['rows'])

    def test_site_stats(self):
        for delta in [0,20,90,1895]:
            with patch.object(a.time,'time',return_value=1800000000+delta):
                self.api('presence',browser='a'*32)
        self.api('presence',browser='b'*32)
        self.assertEqual(a.visits.stats(self.db)['total'],3)
        self.assertRaises(a.Problem,self.api,'presence',browser='invalid')
        self.begin()
        self.api('logout')
        self.api('login',login='old',password=self.pw)
        self.assertIn(' · 2',a.visits.bot_report(self.db,'web:0')[0])
        stats=a.visits.stats(self.db)
        self.assertEqual((stats['accounts'],stats['logins']),(1,2))
        self.assertRaises(a.Problem,self.api,'visits',action='clear')

    def test_site(self):
        site=install.nginx('server {\n    location = / { return 200 "old"; }\n    location / { return 404; }\n}')
        self.assertIn('location = /account/',site)
        self.assertIn('return 404',site)


if __name__=='__main__':
    unittest.main()
