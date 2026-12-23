"""Adapter used inside the portal process and its existing Telegram polling thread."""
from contextlib import closing,contextmanager
from email.message import EmailMessage
import threading
import os
from . import pg,member,member_bot

_guard=threading.Lock()
_engine=None


@contextmanager
def database():
    if not os.environ.get('LASTVN_SHOP_SOCKET'):
        raise RuntimeError('Shop requires PostgreSQL')
    with pg.database(None) as wrapper:
        yield wrapper.conn


def build(a):
    bot=a.tg

    def existing(login):
        field='u.mail=? COLLATE NOCASE' if '@' in login else 'u.name=?'
        with closing(a.connect()) as db:
            rows=db.execute('SELECT u.name,u.salt,u.pw,u.binding,t.uid FROM users u LEFT JOIN telegram t USING(name) WHERE '+field+' LIMIT 2',(login,)).fetchall()
            return rows[0] if len(rows)==1 else None

    def subscription(user):
        item=a.catalog().get(user['name'])
        if not item or not item.get('active') or a.digest(item['token'])!=user['binding']:
            return dict(error='Активной подписки нет.'),400
        return dict(url=a.SUB+item['token'],used=round(item['used']/2**30,2),
                    quota=round(item['quota']/2**30,2) if item['quota'] else None)

    def send(mail,code):
        cfg=a.delivery.config()
        msg=EmailMessage()
        msg['From'],msg['To']=cfg['mail'],mail
        msg['Subject']='LastVN · Код для магазина'
        msg.set_content(f'Код для магазина LastVN — {code}.\nОн действует 5 минут. Никому его не сообщайте.\nЕсли вы не запрашивали код, проигнорируйте письмо.')
        a.delivery.deliver(msg,mail,cfg)

    def deliver(kind,target,number,ticket):
        if kind=='email':
            return a.deliver_limited(send,target,number)
        bot.call(bot.token,'sendMessage',chat_id=target,**member_bot.prompt(number,ticket))

    def throttle(login,ip):
        with closing(a.connect()) as db:
            a.throttle(db,'member-ip:'+ip,18,300)
            a.throttle(db,'member-login:'+login.casefold(),6,300)
            a.throttle(db,'member-global',150,300)

    return member.create(a,database,existing,deliver,lambda:bot.username,subscription,throttle)


def engine(a):
    global _engine
    with _guard:
        if _engine is None:
            _engine=build(a)
        return _engine


def telegram(a,action,cb,msg,uid):
    if cb and action.startswith('store:'):
        ok=member_bot.callback(engine(a).decide,cb)
    elif not cb and action.startswith('/start shoplink_'):
        if member_bot.start_link(engine(a).claim,msg):
            return True
        ok=False
    else:
        return False
    a.tg.call(a.tg.token,'sendMessage',chat_id=uid,
              text='Ответ принят. Вернитесь в магазин.' if ok else 'Запрос недоступен. Начните заново.')
    return True


def handle(a,form,cookies,ip):
    values={k:v.value for k,v in cookies.items()}
    scope='shop:'+values.get(member.BROWSER,'')
    if form['op']=='store_key':
        with closing(a.connect()) as db:
            a.throttle(db,'member-key:'+ip,40,300)
        return a.auth_box.issue(scope),200,None
    private={'password','verify','register','mail','approve'}
    if form['op']=='store_sealed':
        try:
            data=a.auth_box.unwrap(form['jwe'],scope,allowed=private)
        except Exception:
            raise a.Problem('Обновите страницу и повторите вход.') from None
        a.check(data.pop('policy',None)=='read-v1','Подтвердите ознакомление с политикой.')
    else:
        data=dict(form,op=form.get('action',''))
        del data['action']
        a.check(data['op'] in ('me','logout','link','poll','cancel','vpnSubscription'))
    with a.LOCK:
        return member.unpack(engine(a).api(data,values,ip))


def attach(db,cookies,oid,sku):
    if sku.startswith('tr') or member.SID not in cookies:
        return
    sid=engine_session(cookies[member.SID].value)
    db.execute("""INSERT INTO shop_plans(member,sku,oid)
        SELECT member,?,? FROM shop_sessions WHERE sid=? AND expires>now()""",(sku,oid,sid))


def engine_session(token):
    return _engine.sign(token) if _engine else ''
