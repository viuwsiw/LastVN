import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import manager as m
import manager_service as svc
import portal as a


class ManagerTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for key in ('TOKENS','HQ','POLICY','REVOKED','KEY'):
            p=patch.object(svc,key,Path(tmp.name)/key)
            p.start()
            self.addCleanup(p.stop)
        svc.TOKENS.write_text('client '+'a'*32+'\nmama_test '+'b'*32+'\n')
        svc.KEY.write_text('test')
        svc.REVOKED.write_text('["retired"]')
        svc.pending=None
        m.waiting.clear()
        for key,value in [('owner',lambda:42),('call',lambda *args,**kwargs:None)]:
            p=patch.object(svc,key,value)
            p.start()
            self.addCleanup(p.stop)
        p=patch('manager_service.subprocess.run')
        self.run_cli=p.start()
        self.run_cli.return_value.returncode=0
        self.addCleanup(p.stop)
        self.data={n:dict(token=t,active=bool(t),quota=0,rate=0,used=0) for n,t in svc.state().items()}
        self.key=m.ref('client',self.data['client'])

    def test_socket(self):
        import os
        import socket
        import threading
        from types import SimpleNamespace
        path=str(svc.KEY.parent/'manager.sock')
        with socket.socket(socket.AF_UNIX) as server, patch.object(m,'SOCKET',path):
            server.bind(path)
            server.listen()
            with patch.object(svc.pwd,'getpwnam',return_value=SimpleNamespace(pw_uid=os.getuid())):
                def run():
                    svc.serve(server,once=True)
                def command(*args):
                    t=threading.Thread(target=run,daemon=True)
                    t.start()
                    result=m.request(42,*args)
                    t.join(3)
                    self.assertFalse(t.is_alive())
                    return result
                self.assertIsNone(command('delete','client',self.key))
                self.run_cli.assert_not_called()
                self.assertIn('удалён',command('ok',svc.pending[1])['text'])
                self.assertEqual(self.run_cli.call_args.args[0],[svc.ADMIN_CLI,'delete','client'])

    def test_generation(self):
        def simulate(argv,**kwargs):
            with svc.TOKENS.open('a') as f:
                f.write(argv[2]+' '+'c'*32+'\n')
            return type('Completed',(),dict(returncode=0))()
        self.run_cli.side_effect=simulate
        svc.process([42,'add','demo'])
        self.assertEqual(svc.process([42,'ok',svc.pending[1]])['link'],'c'*32)

    def test_confirm(self):
        svc.process([42,'set','client',self.key,100,1500])
        self.run_cli.assert_not_called()
        confirm=[42,'ok',svc.pending[1]]
        self.assertRaises(ValueError,svc.process,[77,*confirm[1:]])
        svc.process(confirm)
        svc.process(confirm)
        self.run_cli.assert_called_once()
        self.assertEqual(self.run_cli.call_args.args[0],[svc.LIMITS,'set','client','100','1500'])

    def test_stale(self):
        svc.process([42,'delete','client',self.key])
        svc.TOKENS.write_text('client '+'d'*32+'\n')
        self.assertRaises(ValueError,svc.process,[42,'ok',svc.pending[1]])
        self.run_cli.assert_not_called()

    def test_cancel(self):
        svc.process([42,'add','demo'])
        nonce=svc.pending[1]
        svc.process([42,'cancel',nonce])
        svc.process([42,'ok',nonce])
        self.run_cli.assert_not_called()

    def test_invalid(self):
        for args in [['add','../abc'],['add','--help'],['add','x;ls'],['rotate','client',self.key],
                     ['delete','mama_test',m.ref('mama_test',self.data['mama_test'])],
                     ['set','client',self.key,-1,2],['set','client',self.key,0,10001]]:
            self.assertRaises(ValueError,svc.process,[42,*args])
        self.run_cli.assert_not_called()

    def test_capacity(self):
        svc.HQ.write_text(json.dumps(dict(pool=24000,cir=1500,shared=True)))
        svc.POLICY.write_text(json.dumps({i:{} for i in range(8)}))
        self.assertRaises(OverflowError,svc.process,[42,'add','demo'])
        svc.HQ.write_text(json.dumps(dict(pool=24000,cir=1500,shared=True,scheduler='demand')))
        svc.POLICY.write_text(json.dumps({i:{} for i in range(32)}))
        self.assertEqual(svc.plan(['add','demo'])[0][1:], ['add','demo'])

    def test_menu(self):
        with patch.object(a,'catalog',return_value=self.data),patch.object(m,'request',return_value=None) as request:
            self.assertIn('LastOS',m.menu(a,42,'/admin',False)[0])
            m.menu(a,42,'m:new',True)
            m.menu(a,42,'demo',False)
            request.assert_called_once_with(42,'add','demo')
            self.assertIn(a.SUB,m.menu(a,42,'m:link:'+self.key,True)[0])
            m.menu(a,42,'m:limit:'+self.key,True)
            m.menu(a,42,'0 1500',False)
            request.assert_called_with(42,'set','client',self.key,0,1500)
            m.menu(a,42,'m:reissue:'+m.ref('retired',self.data['retired']),True)
            self.assertEqual(request.call_args.args[1],'reissue')

    def click(self,action,api,db=None,protected=False):
        msg={'message_id':8,'has_protected_content':protected,'chat':{'type':'private','id':42},'from':{'id':888}}
        query={'from':{'id':42},'id':'1234','message':msg,'data':action}
        with patch.object(a.tg,'call',side_effect=api) as calls:
            a.tg.handle(a,db,{'callback_query':query})
            return calls.call_args_list

    def test_access_submenu(self):
        with patch.object(a,'catalog',return_value=self.data), patch.object(m,'request') as req:
            card = m.menu(a,42,'m:view:'+self.key,True)
            self.assertNotIn('m:delete:',str(card))
            access = m.menu(a,42,'m:access:'+self.key,True)
            self.assertIn('m:delete:',str(access))
            req.assert_not_called()

    def test_expired_ack(self):
        with patch.object(a.tg,'authorized',return_value=True),patch.object(a,'catalog',return_value=self.data):
            for action in ('m:list','users','m:view:'+self.key,'m:new'):
                calls=self.click(action,[TimeoutError(),{'message_id':9}])
                self.assertEqual([x.args[1] for x in calls],['answerCallbackQuery','sendMessage'])
                self.assertIn('reply_markup',calls[-1].kwargs)
                self.assertEqual(calls[-1].kwargs['chat_id'],42)
            m.waiting.clear()

    def test_edit_fallback(self):
        with patch.object(a.tg,'authorized',return_value=True),patch.object(a,'dashboard',return_value=dict(nodes=dict(ru=True,de=True,mail=False))):
            for action in ('nodes','live','counts'):
                calls=self.click(action,[True,RuntimeError(),{'message_id':9}],protected=True)
                self.assertEqual([x.args[1] for x in calls],['answerCallbackQuery','editMessageText','sendMessage'])
                self.assertIn('LastVN',calls[-1].kwargs['text'])

    def test_button_access(self):
        with patch.object(a.tg,'authorized',return_value=False),patch.object(m,'request') as req:
            calls=self.click('m:delete:'+self.key,[True,{'message_id':9}])
            self.assertIn('закрыт',calls[-1].kwargs['text'])
            req.assert_not_called()
        with patch.object(a.tg,'authorized',side_effect=FileNotFoundError()):
            calls=self.click('/id',[True,{'message_id':9}])
            self.assertIn('42',calls[-1].kwargs['text'])

    def test_approval_click_once(self):
        with patch.object(a.tg,'authorized',return_value=True),patch.object(a,'catalog',return_value=self.data),patch.object(m,'request',return_value={'text':'OK'}) as req:
            calls=self.click('m:ok:example',[TimeoutError(),{'message_id':9}])
            req.assert_called_once_with(42,'ok','example')
            self.assertEqual(calls[-1].kwargs['text'],'OK')

    def test_permissions(self):
        with patch.object(a.tg,'authorized',return_value=False),patch.object(m,'request') as req,patch.object(a.tg,'call'):
            from unittest.mock import MagicMock
            for kind in ('private','group'):
                a.tg.handle(a,MagicMock(),{'message':{'chat':{'type':kind,'id':42},'from':{'id':42},'text':'/admin'}})
            req.assert_not_called()


if __name__=='__main__':
    unittest.main()
