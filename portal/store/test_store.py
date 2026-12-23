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
    for value in (key,'1349 ₽','500 TRY'):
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
    self.assertIn('СБП',self.tg(11,'shop:pay:'+key)['text'])
    self.tg(99,'shop:paid:'+key)
    self.assertNotIn('СБП',self.tg(11,'shop:pay:'+key)['text'])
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

 def test_payment_routes(self):
    card='4242424242424242'
    (a.DATA/'shop.transfer').write_text('+70000000000\n'+card+'\nTEST USER\n')
    with patch.dict(os.environ,CREDENTIALS_DIRECTORY=str(a.DATA)):
        for sku,account,state in [('pk3','new','paid'),('tr500','none','done'),('renew','existing','cancel')]:
            result=self.submit(sku=sku,account=account,register='yes' if account=='new' else 'no')
            key=result['order']
            start='/start '+result['url'].split('=')[1]
            response=self.tg(11,start)
            pay='shop:pay:'+key
            by='shop:by:'+key
            self.assertEqual(response['reply_markup']['inline_keyboard'][0][0],
                             {'text':'Оплатить','callback_data':pay})
            self.assertNotIn(card,str(response))
            listing=self.tg(11,'/orders')['reply_markup']['inline_keyboard']
            shortcut=next(row[1] for row in listing if row[0].get('callback_data')=='shop:view:'+key)
            self.assertEqual(shortcut,dict(text='Реквизиты',callback_data=pay))
            payment=self.tg(11,shortcut['callback_data'])
            self.assertIn(f'Оплата заказа №{key} lastvn.ru',payment['text'])
            self.assertIn('+70000000000',payment['text'])
            self.assertNotIn(card,str(payment))
            self.assertIn(by,str(payment))
            self.assertIn('copy_text',str(payment))
            response=self.tg(11,by)
            self.assertIn('Беларуси',response['text'])
            self.assertIn(card,response['text'])
            self.assertIn('TEST USER',response['text'])
            self.assertNotIn('+70000000000',str(response))
            for uid in (12,99):
                self.assertNotIn(card,str(self.tg(uid,by)))
                self.assertNotIn('+70000000000',str(self.tg(uid,pay)))
            self.assertEqual(self.db.execute('SELECT state FROM shop_orders WHERE id=?',(key,)).fetchone()[0],'new')
            with self.db:
                self.db.execute('UPDATE shop_orders SET state=? WHERE id=?',(state,key))
            self.assertNotIn(pay,str(self.tg(11,'/orders')))
            self.assertNotIn('Оплатить',str(self.tg(11,'shop:view:'+key)))
            self.assertNotIn(card,str(self.tg(11,by)))
            self.assertNotIn('+70000000000',str(self.tg(11,pay)))

class TransferTests(unittest.TestCase):
 def test_transfer_input(self):
    from store.payment_update import credential
    self.assertEqual(credential('+70000000000 СБП Т-Банк / 4242424242424242 TEST USER'),
                     b'+70000000000\n4242424242424242\nTEST USER\n')
    expected=credential('+70000000000 / 4242424242424242 TEST USER')
    for bank in ('SBP T-BANK','sbp t-bank','СБП Т-Банк','СБП Т-БАНК'):
        with self.subTest(bank=bank):
            self.assertEqual(credential(f'+70000000000 {bank} / 4242424242424242 TEST USER'),expected)
    for bad in ['bad','+70000000000 SBP OTHER / 4242424242424242 TEST USER','+70000000000 / 4242424242424243 TEST USER']:
        with self.assertRaises(SystemExit):
            credential(bad)
