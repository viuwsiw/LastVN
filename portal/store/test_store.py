import os,tempfile,unittest
from unittest.mock import patch
from pathlib import Path
import portal as a,telegram_bot as bot,store,delivery

class Orders(unittest.TestCase):
 def setUp(self):
    tmp=tempfile.TemporaryDirectory()
    self.addCleanup(tmp.cleanup)
    self.sent=[]
    def capture(key,method,**body):
        self.sent.append(body)
        return {'message_id':len(self.sent)}
    for p in (patch.object(a,'DATA',Path(tmp.name)),patch.object(bot,'owner',return_value=99),
              patch.object(bot,'authorized',side_effect=lambda a,d,uid:uid==99),patch.object(bot,'call',side_effect=capture),
              patch.object(bot,'username','Test_bot'),patch.dict(os.environ,LASTVN_SHOP_VERSION=store.VERSION,LASTVN_SBP="+70000000000")):
        p.start()
        self.addCleanup(p.stop)
    a.init()
    self.db=a.connect()
    self.addCleanup(self.db.close)
    self.data=dict(op='shop_order',sku='tr500',account='none',register='no',terms=store.VERSION,consent=store.VERSION,email='test@example.org')
 def submit(self,**changes):
    return store.submit(a,bot,self.db,self.data|changes,'local')
 def tg(self,uid,text,mid=None):
    msg={'chat':{'id':uid,'type':'private'},'from':{'id':uid},'text':text}
    if mid:msg['reply_to_message']={'message_id':mid}
    bot.dispatch(a,self.db,uid,text,text.startswith('shop:'),msg)
    return self.sent[-1]
 def test_private(self):
    result=self.submit()
    key=result['order']
    start='/start '+result['url'].split('=')[1]
    self.assertFalse(self.db.execute('select * from shop_queue').fetchall())
    response=self.tg(11,start)['text']
    for value in (key,'1349 ₽','+70000000000','ИП Юдину А.В.','500 TRY'):
        self.assertIn(value,response)
    self.tg(11,start)
    self.assertNotIn('test@example.org',self.tg(12,start)['text'])
    self.assertNotIn('test@example.org',self.tg(12,'shop:view:'+key)['text'])
    jobs=self.db.execute('select * from shop_queue').fetchall()
    self.assertEqual(len(jobs),2)
    with patch.object(delivery,'config',return_value={'mail':'test@example.org'}),patch.object(delivery,'deliver') as mail:
        for j in jobs:store.deliver(a,bot,self.db,j)
        self.assertEqual(mail.call_args.args[1],store.CONTACT)
        self.assertEqual(self.sent[-1]['chat_id'],99)
    for uid,dest in [(11,99),(99,11)]:
        self.tg(uid,'shop:write:'+key)
        self.tg(uid,'Здравствуйте',len(self.sent))
        store.deliver(a,bot,self.db,self.db.execute('select * from shop_queue order by n desc').fetchone())
        self.assertEqual(self.sent[-1]['chat_id'],dest)
        self.assertIn('Здравствуйте',self.sent[-1]['text'])
    self.assertFalse(store.handle(a,bot,self.db,11,'/login',False,{}))
    self.assertFalse(store.handle(a,bot,self.db,11,'привет',False,{}))
    self.tg(11,'shop:paid:'+key)
    self.assertIn('СБП',self.tg(11,'shop:view:'+key)['text'])
    self.tg(99,'shop:paid:'+key)
    self.assertNotIn('СБП',self.tg(11,'shop:view:'+key)['text'])
 def test_validation(self):
    for fields in [dict(password='x'),dict(terms=''),dict(consent=''),dict(amount='1'),dict(sku='new',account='new'),dict(email='x')]:
        with self.assertRaises(a.Problem):self.submit(**fields)
    result=self.submit(sku='new',account='new',register='yes')
    with patch.object(store,'now',return_value=store.now()+905):
        self.assertNotIn('test@example.org',self.tg(11,'/start '+result['url'].split('=')[1])['text'])
 def test_export(self):
    import io,zipfile,json
    for sku,account in [('tr500','none'),('new','new'),('pl6','existing')]:
        result=self.submit(sku=sku,account=account,register='yes' if account=='new' else 'no')
        key=result['order']
        self.tg(11,'/start '+result['url'].split('=')[1])
        cmd='shop:export:'+key
        for uid in (11,12):
            self.assertNotIn('document',self.tg(uid,cmd))
        self.tg(99,'shop:cancel:'+key)
        with patch.object(store.records,'TEXTS',{}),patch.object(store.records,'VERSION','changed'):
            message=self.tg(99,cmd)
        self.assertEqual(message['chat_id'],99)
        name,archive=message['document']
        self.assertEqual(key,name)
        body,_=bot.photo_form(message)
        self.assertIn(archive,body)
        with zipfile.ZipFile(io.BytesIO(archive)) as z:
            r=json.loads(z.read('receipt.json'))
            self.assertEqual(r['order']['id'],key)
            self.assertEqual(r['checks']['register']['checked'],True if account=='new' else None)
            for k,f in store.records.FILES.items():
                self.assertTrue(r['checks'][k]['checked'])
                self.assertEqual(z.read(f).decode(),store.records.TEXTS[k])
            self.assertIn(key,z.read('consents.csv').decode('utf-8-sig'))
 def test_atomic_save(self):
    with patch.object(store.records,'save',side_effect=RuntimeError):
        with self.assertRaises(RuntimeError): self.submit()
    self.assertFalse(self.db.execute('select * from shop_orders').fetchall())
    self.submit()
    self.db.execute('delete from shop_orders')
    self.assertFalse(self.db.execute('select * from shop_receipts').fetchall())
