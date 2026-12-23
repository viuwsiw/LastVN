"""LastVN storefront with an optional dedicated PostgreSQL database."""
from . import records, pg
import os
import re
import secrets
import time
from contextlib import closing
from email.message import EmailMessage
from pathlib import Path

ROOT = Path(__file__).parent
VERSION = records.VERSION
SCHEMA = """
CREATE TABLE IF NOT EXISTS shop_orders(
 id TEXT PRIMARY KEY, created INTEGER, sku TEXT, label TEXT, amount INTEGER,
 account TEXT, email TEXT, consent TEXT, terms TEXT, ticket TEXT UNIQUE,
 uid INTEGER, state TEXT DEFAULT 'new', claimed INTEGER);
CREATE INDEX IF NOT EXISTS shop_by_user ON shop_orders(uid,created);
CREATE TABLE IF NOT EXISTS shop_reply(uid INTEGER, mid INTEGER, oid TEXT, expires INTEGER, PRIMARY KEY(uid,mid));
CREATE TABLE IF NOT EXISTS shop_log(n INTEGER PRIMARY KEY,oid TEXT,staff INTEGER,body TEXT,ts INTEGER);
CREATE INDEX IF NOT EXISTS shop_thread ON shop_log(oid,n);
CREATE TABLE IF NOT EXISTS shop_queue(n INTEGER PRIMARY KEY,oid TEXT,kind TEXT,body TEXT,tries INTEGER DEFAULT 0,due INTEGER DEFAULT 0);
""" + records.SCHEMA
ITEMS = {'new':('ChatGPT Plus · 1 месяц · новый аккаунт с привязкой телефона',1299),
         'renew':('ChatGPT Plus · 1 месяц · продление',2599)}
for amount,price in zip([250,500,1000,2000],[699,1349,2599,4999]):
    ITEMS['tr'+str(amount)]=(f'App Store Gift Card · Турция · {amount} TRY',price)
for region,country,prices in [('pl','Польша',[3599,6399,10999]),('pk','Пакистан',[1999,2999,3999])]:
    for term,price in zip([3,6,12],prices):
        ITEMS[region+str(term)]=(f'Spotify Premium · {country} · {term} мес.',price)
CONTACT='yudinanthony@yandex.ru'
STATES={'new':'Открыт','paid':'Оплата проверена','done':'Выполнен','cancel':'Отменён'}

def now():
    return int(time.time())

def submit(a,bot,db,data,ip):
    a.check(os.getenv('LASTVN_SHOP_VERSION')==VERSION and bot.username and bot.owner(),
            'Приём заявок пока закрыт.')
    a.throttle(db,'shop:'+ip,10,600)
    a.check(set(data)=={'op','sku','email','account','terms','consent','register'})
    a.check(data['terms']==data['consent']==VERSION,'Подтвердите оба документа в актуальной редакции.')
    sku=data['sku']
    a.check(sku in ITEMS)
    if sku.startswith('tr'):
        try:
            payment_details()
        except (OSError,ValueError):
            raise a.Problem('Оплата карт временно недоступна.')
    label,price=ITEMS[sku]
    account=data['account']
    valid=['new','existing'] if sku[:2] in ('pk','pl') else ['none' if sku.startswith('tr') else 'new' if sku=='new' else 'existing']
    a.check(account in valid and data['register']==('yes' if account=='new' else 'no'),'Подтвердите тип аккаунта.')
    email=data['email'].strip()
    a.check(len(email)<=254 and '..' not in email and re.fullmatch(r'[A-Za-z0-9_+%-][A-Za-z0-9._+%-]{0,63}@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.[A-Za-z]{2,63}',email),'Проверьте адрес почты.')
    ticket=secrets.token_urlsafe(24)
    oid=secrets.token_hex(5).upper()
    ts=now()
    with pg.database(db) as db, db:
        db.execute('INSERT INTO shop_orders(id,created,sku,label,amount,account,email,consent,terms,ticket) VALUES(?,?,?,?,?,?,?,?,?,?)',
                   (oid,ts,sku,label,price,account,email,VERSION,VERSION,bot.secret(ticket)))
        records.save(db,oid,ts,data)
    return dict(order=oid,url=f'https://t.me/{bot.username}?start=shop_{ticket}')

def summary(o):
    account={'new':'Регистрация на указанную почту','existing':'Действующий аккаунт','none':''}[o['account']]
    return '\n'.join(filter(None,[f"LastVN · №{o['id']} · {STATES[o['state']]}",o['label'],account,o['email'],f"{o['amount']} ₽"]))

def payment_details():
    folder=os.getenv('CREDENTIALS_DIRECTORY')
    path=Path(folder)/'shop.transfer' if folder else None
    if path and path.is_file():
        phone,card,recipient=path.read_text().splitlines()
    else:
        phone,card,recipient=os.getenv('LASTVN_SBP',''),'',''
    if not re.fullmatch(r'\+7[0-9]{10}',phone):
        raise ValueError('Missing SBP configuration')
    if card and (not re.fullmatch('[0-9]{16}',card) or not re.fullmatch('[A-Z ]{3,64}',recipient)):
        raise ValueError('Invalid transfer configuration')
    return phone,card,recipient


def transfer(o,belarus):
    key=o['id']
    back=[[('Вернуться к заказу','shop:view:'+key)]]
    try:
        phone,card,recipient=payment_details()
    except (OSError,ValueError):
        return 'Реквизиты временно недоступны. Напишите в чат заказа.',back
    title=f"Заказ №{key} · {o['amount']} ₽\n"
    notice='\n\nЕсли уже оплатили, не переводите повторно. Напишите в чат заказа.'
    def copy(label,value):
        return [(label,{'copy_text':{'text':value}})]
    if belarus:
        if not card:
            return 'Переводы из Беларуси временно недоступны.',back
        text=title+f'\nТолько для переводов из Беларуси\nТ-Банк · {recipient}\n{card}'
        rows=[copy('Скопировать номер карты',card),[('Оплата по СБП','shop:pay:'+key)]]
    else:
        comment=f'Оплата заказа №{key} lastvn.ru'
        text=title+f'\nСБП · Т-Банк\n{phone}\n\nКомментарий к переводу СБП\n{comment}'
        rows=[copy('Скопировать телефон',phone),copy('Скопировать комментарий',comment)]
        if card:
            rows.append([('Перевод из Беларуси','shop:by:'+key)])
    return text+notice,rows+[[('Написать по заказу','shop:write:'+key)]]+back


def buttons(o,admin):
    key=o['id']
    rows=[]
    if not admin and o['state']=='new':
        rows.append([('Оплатить','shop:pay:'+key)])
    if o['state'] in ('new','paid'):
        rows.append([('Ответить' if admin else 'Написать по заказу','shop:write:'+key)])
        if admin:
            step=('Подтвердить оплату','paid') if o['state']=='new' else ('Завершить','done')
            rows.append([(step[0],'shop:ask'+step[1]+':'+key),('Отменить','shop:askcancel:'+key)])
    if admin:
        rows.append([("Выгрузить согласия", "shop:export:"+key)])
    return rows+[[('История','shop:log:'+key),('Все заказы','shop:list:0')],[('Меню VPN','account')]]

def enqueue(db,key,kind,body=''):
    db.execute('INSERT INTO shop_queue(oid,kind,body) VALUES(?,?,?)',(key,kind,body))

def send(bot,uid,text,rows):
    return bot.call(bot.token,'sendMessage',protect_content=True,**bot.screen_body(uid,text,rows))

def handle(a,bot,db,uid,action,cb,msg):
    if not (action=='/orders' or (cb and action.startswith('shop:')) or
            (not cb and (action.startswith('/start shop_') or
             (msg.get('reply_to_message') and not action.startswith('/'))))):
        return False
    with pg.database(db) as shop:
        return handle_shop(a,bot,db,shop,uid,action,cb,msg)


def handle_shop(a,bot,local,db,uid,action,cb,msg):
    reply=msg.get('reply_to_message',{})
    prompt=None
    if not cb and reply and not action.startswith('/'):
        prompt=db.execute('SELECT * FROM shop_reply WHERE uid=? AND mid=?',(uid,reply.get('message_id'))).fetchone()
    claim=not cb and action.startswith('/start shop_')
    if not (prompt or claim or (cb and action.startswith('shop:')) or action=='/orders'):
        return False
    def say(text,rows=None):
        send(bot,uid,text,rows or [[('Заказы','shop:list:0')]])
        return True
    admin=uid==bot.owner()
    if admin and not bot.authorized(a,local,uid):
        return say('Доступ администратора не подтверждён.',[])
    try:
        a.throttle(local,'shopbot:'+str(uid),80 if admin else 25,60)
    except a.Problem:
        return say('Попробуйте через минуту.')
    if claim:
        ticket=bot.secret(action[len('/start shop_'):])
        with db:
            statement='SELECT * FROM shop_orders WHERE ticket=?'
            if isinstance(db,pg.StoreDB):
                statement+=' FOR UPDATE'
            else:
                db.execute('BEGIN IMMEDIATE')
            o=db.execute(statement,(ticket,)).fetchone()
            if o and o['uid'] is None and o['created']>now()-900 and not admin:
                db.execute('UPDATE shop_orders SET uid=?,claimed=? WHERE id=?',(uid,now(),o['id']))
                for kind in ('mail','admin'):
                    enqueue(db,o['id'],kind)
            elif not o or o['uid']!=uid:
                o=None
        if not o:
            return say('Ссылка недоступна. Оформите заявку заново с клиентского аккаунта.')
        op,key='view',o['id']
    elif prompt:
        op,key='reply',prompt['oid']
    elif action=='/orders':
        op,key='list','0'
    else:
        _,op,key=action.split(':',2)
    if op=='list':
        page=int(key)
        query='SELECT * FROM shop_orders WHERE '+('uid IS NOT NULL' if admin else 'uid=?')+' ORDER BY claimed DESC,id LIMIT 7 OFFSET ?'
        items=db.execute(query,(() if admin else (uid,))+(page*6,)).fetchall()
        rows=[]
        for item in items[:6]:
            row=[(f"№{item['id']} · {item['label'].split(' · ')[0]}",'shop:view:'+item['id'])]
            if not admin and item['state']=='new':
                row.append(('Реквизиты','shop:pay:'+item['id']))
            rows.append(row)
        if page: rows.append([('←','shop:list:'+str(page-1))])
        if len(items)>6: rows.append([('→','shop:list:'+str(page+1))])
        return say(('Заказы клиентов' if admin else 'Мои заказы') if items else 'Заказов пока нет',rows+[[('Меню VPN','live' if admin else 'account')]])
    o=db.execute('SELECT * FROM shop_orders WHERE id=? AND uid IS NOT NULL',(key,)).fetchone()
    if not o or (not admin and uid!=o['uid']):
        return say('Заказ недоступен.')
    rows=buttons(o,admin)
    if op=='export' and admin and cb:
        try:
            archive=records.export(db,o)
        except ValueError:
            return say('Данные согласий не прошли проверку. Выгрузка остановлена.',rows)
        if archive is None:
            return say('Для этого заказа нет архивного снимка согласий.',rows)
        bot.call(bot.token,'sendDocument',chat_id=uid,document=(key,archive),
                 caption='LastVN · Согласия по заказу №'+key)
        return True
    if op=='log':
        history=db.execute('SELECT * FROM shop_log WHERE oid=? ORDER BY n DESC LIMIT 20',(key,)).fetchall()
        parts=[]
        for item in history:
            line=('Администратор' if item['staff'] else 'Клиент')+' · '+item['body']
            if sum(map(len,parts))+len(line)>3400: break
            parts.append(line)
        return say('№'+key+' · Последние сообщения\n\n'+('\n\n'.join(reversed(parts)) or 'Сообщений пока нет.'),[[('К заказу','shop:view:'+key)]])
    if op in ('pay','by'):
        if admin or o['state']!='new':
            return say('Оплата недоступна. Проверьте статус заказа.',rows)
        return say(*transfer(o,op=='by'))
    if op=='view':
        return say(summary(o),rows)
    if op=='reply' and (not prompt or prompt['expires']<=now()):
        return say('Время ответа истекло. Откройте заказ снова.',rows)
    if o['state'] not in ('new','paid'):
        return say('Заказ закрыт.',rows)
    if op=='write':
        m=bot.call(bot.token,'sendMessage',chat_id=uid,protect_content=True,
                   text='№'+key+' · Ответьте на это сообщение текстом в течение 15 минут. Не отправляйте пароли и коды входа.',
                   reply_markup={'force_reply':True,'input_field_placeholder':'Сообщение по заказу №'+key})
        with db:
            db.execute('INSERT INTO shop_reply VALUES(?,?,?,?)',(uid,m['message_id'],key,now()+900))
        return True
    if op=='reply':
        if not action or len(action)>1400:
            return say('Нужен текст до 1400 символов.',rows)
        with db:
            changed=db.execute('UPDATE shop_reply SET expires=0 WHERE uid=? AND mid=? AND expires>?',(uid,prompt['mid'],now()))
            if changed.rowcount:
                db.execute('INSERT INTO shop_log(oid,staff,body,ts) VALUES(?,?,?,?)',(key,int(admin),action,now()))
                enqueue(db,key,'client' if admin else 'admin',action)
        return say('Сообщение в очереди · №'+key,rows)
    allowed=['paid','cancel'] if o['state']=='new' else ['done','cancel']
    if admin and op.startswith('ask') and op[3:] in allowed:
        return say(summary(o)+'\nИзменить статус на «'+STATES[op[3:]]+'»?',[[('Да','shop:'+op[3:]+':'+key),('Назад','shop:view:'+key)]])
    if admin and op in allowed:
        with db:
            if db.execute('UPDATE shop_orders SET state=? WHERE id=? AND state=?',(op,key,o['state'])).rowcount:
                enqueue(db,key,'client','Статус изменён · '+STATES[op])
        return say('№'+key+' · '+STATES[op],[[('К заказу','shop:view:'+key)]])
    return say('Обновите карточку заказа.')

def deliver(a,bot,db,job,local=None):
    if local is None: local=db
    o=db.execute('SELECT * FROM shop_orders WHERE id=?',(job['oid'],)).fetchone()
    if not o: return
    if job['kind']=='mail':
        import delivery
        cfg=delivery.config()
        msg=EmailMessage()
        msg['From'],msg['To']=cfg['mail'],CONTACT
        msg['Subject']='LastVN · заказ №'+o['id']
        msg.set_content(summary(o))
        delivery.deliver(msg,CONTACT,cfg)
    else:
        admin=job['kind']=='admin'
        uid=bot.owner() if admin else o['uid']
        if admin and not bot.authorized(a,local,uid):
            raise PermissionError
        text=summary(o)
        if job['body']:
            text+='\n\n'+('Клиент' if admin else 'Администратор')+'\n'+job['body']
        send(bot,uid,text,buttons(o,admin))

def worker(a,bot):
    ready=False
    cleanup=0
    while True:
        try:
            with closing(a.connect()) as local, pg.database(local) as db:
                if cleanup<now():
                    with db:
                        db.execute('DELETE FROM shop_orders WHERE uid IS NULL AND created<=?',(now()-900,))
                        db.execute('DELETE FROM shop_reply WHERE expires<?',(now()-86400,))
                    cleanup=now()+300
                job=db.execute('SELECT * FROM shop_queue WHERE due<=? ORDER BY n LIMIT 1',(now(),)).fetchone()
                if not ready and isinstance(db,pg.StoreDB):
                    Path('/run/lastvn-portal/shop-ready').write_text(str(os.getpid()))
                    ready=True
                if job:
                    try:
                        deliver(a,bot,db,job,local)
                    except Exception as exc:
                        print('shop delivery',job['kind'],type(exc).__name__,flush=True)
                        with db:
                            db.execute('UPDATE shop_queue SET tries=tries+1,due=? WHERE n=?',(now()+min(3600,10*2**min(9,job['tries'])),job['n']))
                    else:
                        with db:
                            db.execute('DELETE FROM shop_queue WHERE n=?',(job['n'],))
                    continue
        except Exception as exc:
            print('shop worker',type(exc).__name__,flush=True)
        time.sleep(2)
