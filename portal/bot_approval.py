"""Private, linked-account login. The bot never receives the browser secret."""
from contextlib import closing
import re
import secrets
import threading
import time

COOKIE = '__Host-lastvn_request'
TTL = 120
SEND = threading.BoundedSemaphore(3)
SCHEMA = """
CREATE TABLE IF NOT EXISTS bot_approval(
 id TEXT PRIMARY KEY, browser TEXT UNIQUE NOT NULL, name TEXT, uid INTEGER,
 expires INTEGER NOT NULL, state TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS approval_unlink AFTER DELETE ON telegram BEGIN
 DELETE FROM bot_approval WHERE uid=OLD.uid OR name=OLD.name;
END;
CREATE TRIGGER IF NOT EXISTS approval_relink AFTER UPDATE ON telegram BEGIN
 DELETE FROM bot_approval WHERE uid=OLD.uid OR name=OLD.name;
END;
CREATE TRIGGER IF NOT EXISTS approval_remove AFTER DELETE ON users BEGIN
 DELETE FROM bot_approval WHERE name=OLD.name;
END;
CREATE TRIGGER IF NOT EXISTS approval_password AFTER UPDATE OF pw ON users BEGIN
 DELETE FROM bot_approval WHERE name=OLD.name;
END;
"""
LINK = """SELECT a.name,a.uid FROM bot_approval a JOIN users u ON u.name=a.name
 JOIN telegram t ON t.name=u.name AND t.uid=a.uid WHERE a.id=? AND a.expires>? """


def notify(app, request, number):
    try:
        with closing(app.connect()) as db:
            row = db.execute(LINK+"AND a.state='wait'",(request,time.time())).fetchone()
        if row:
            app.tg.call(app.tg.token, 'sendMessage', chat_id=row['uid'], protect_content=True,
                text=f"Вход на lastvn.ru · {row['name']}\n\nНомер запроса — {number}\n"
                     "Нажмите «Войти», только если вы сами открыли сайт и видите там этот номер. "
                     "Иначе отклоните запрос. Действует 2 минуты.",
                reply_markup={'inline_keyboard':[[
                    {'text':'Войти','callback_data':'auth:y:'+request},
                    {'text':'Отклонить','callback_data':'auth:n:'+request}]]})
    except Exception as exc:
        print('Login delivery unavailable', type(exc).__name__, flush=True)
    finally:
        SEND.release()


def begin(app, db, form, ip, previous):
    app.check(form.get('policy')=='read-v1','Подтвердите ознакомление с политикой.')
    app.check(app.tg.token and app.tg.username,'Бот пока недоступен. Войдите по паролю.')
    login = form.get('login','').strip()
    app.check(0<len(login)<=254, 'Введите логин или почту.')
    app.throttle(db,'approval-ip:'+ip,6,300)
    app.throttle(db,'approval-all',90,300)
    app.throttle(db,'approval-login:'+login.casefold(),3,300)
    request = secrets.token_urlsafe(24)
    browser = secrets.token_urlsafe(32)
    number = f'{secrets.randbelow(10000):04}'
    now = int(time.time())
    with db:
        db.execute('BEGIN IMMEDIATE')
        db.execute('DELETE FROM bot_approval WHERE expires<=? OR browser=?',(now,app.digest(previous)))
        field = 'u.mail=? COLLATE NOCASE' if '@' in login else 'u.name=?'
        rows = db.execute('SELECT u.name,t.uid FROM users u LEFT JOIN telegram t USING(name) WHERE '+field+' LIMIT 2',(login,)).fetchall()
        name, uid = rows[0] if len(rows)==1 and rows[0]['uid'] else (None,None)
        if uid and db.execute("SELECT 1 FROM bot_approval WHERE uid=? AND expires>?",(uid,now+TTL-30)).fetchone():
            name,uid = None,None
        db.execute("INSERT INTO bot_approval VALUES(?,?,?,?,?,'wait')",
                   (request,app.digest(browser),name,uid,now+TTL))
    # Identical outward response for a missing account or Telegram binding.
    app.check(SEND.acquire(blocking=False),'Сервис занят. Повторите позже.')
    threading.Thread(target=notify,args=(app,request,number),daemon=True).start()
    return dict(request=request,number=number),browser


def decide(db, uid, action):
    match = re.fullmatch(r'auth:([yn]):([A-Za-z0-9_-]{32})',action)
    if match:
        approve = match[1]=='y'
        with db:
            db.execute('BEGIN IMMEDIATE')
            row = db.execute(LINK+"AND a.uid=? AND a.state='wait'",(match[2],time.time(),uid)).fetchone()
            if row:
                db.execute('UPDATE bot_approval SET state=? WHERE id=?',('yes' if approve else 'no',match[2]))
                return 'Вход подтверждён. Вернитесь на сайт.' if approve else 'Вход отклонён.'
    return 'Запрос истёк, отменён или уже обработан.'


def poll(app,db,form,browser):
    request = form.get('request','')
    app.check(browser and re.fullmatch(r'[A-Za-z0-9_-]{32}',request),app.EXPIRED)
    with db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT state FROM bot_approval WHERE id=? AND browser=? AND expires>?',
                         (request,app.digest(browser),time.time())).fetchone()
        if not row:
            return dict(state='expired'),None
        if row[0]=='wait' and form['op']!='approval_cancel':
            return dict(state='wait'),None
        current = db.execute(LINK,(request,time.time())).fetchone()
        db.execute('DELETE FROM bot_approval WHERE id=?',(request,))
        if form['op']=='approval_cancel' or row[0]!='yes' or not current:
            return dict(state='denied'),None
        return app.session(db,current['name'])
