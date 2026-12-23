"""LastVN account service. Only nginx can reach the Unix socket."""
import sys
import invitations
import session_risk as risk
import bot_approval
import monitor
import visits
import auth_box
import telegram_bot as tg
import hashlib
import hmac
import json
import re
import secrets
import delivery
import health
import telegram_login as oidc_login
import socketserver
import sqlite3
import threading
import time
from contextlib import closing
from email.message import EmailMessage
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler
from pathlib import Path

PUBLIC_ONLY = False
HOST = 'https://92-243-74-67.sslip.io'
LEGACY_SUB = HOST + ':19443/sub/'
SUB = 'https://lastvn.ru/sub/'
COOKIE = '__Host-lastvn_session'
OIDC = None
DATA = Path('/var/lib/lastvn-portal')
SNAP = Path('/run/lastvn-data/accounts.json')
LOGIN = re.compile(r'[A-Za-z0-9_.-]{1,64}')
LOCK = threading.BoundedSemaphore(3)
MAIL_SLOT = threading.BoundedSemaphore(1)
DENIED = 'Проверьте логин, пароль и ссылку подписки.'
EXPIRED = 'Код неверен или истёк. Запросите новый код.'


class Problem(Exception):
    pass


def check(ok, error=DENIED):
    if not ok:
        raise Problem(error)


def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()


def password(value, salt):
    if len(salt)==20 and salt.startswith(b'A2ID'):
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
        return Argon2id(salt=salt[4:],length=32,iterations=3,lanes=1,memory_cost=65536).derive(value.encode())
    return hashlib.scrypt(value.encode(), salt=salt, n=32768, r=8, p=2, maxmem=80 << 20)


def new_password(value):
    check(10 <= len(value) <= 128 and value.strip() and value != '1111',
          'Новый пароль должен содержать от 10 до 128 символов.')
    salt = b'A2ID'+secrets.token_bytes(16)
    return salt, password(value, salt)


def connect():
    db = sqlite3.connect(DATA/'accounts.db', timeout=10)
    db.row_factory = sqlite3.Row
    return db


def init():
    with closing(connect()) as db:
        db.executescript('''
        CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, salt BLOB, pw BLOB,
          mail TEXT UNIQUE, binding TEXT);
        CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, name TEXT, expires INTEGER);
        CREATE TABLE IF NOT EXISTS challenges(id TEXT PRIMARY KEY, purpose TEXT, name TEXT,
          mail TEXT, secret TEXT, expires INTEGER, tries INTEGER, scope TEXT);
        CREATE TABLE IF NOT EXISTS limits(k TEXT PRIMARY KEY, count INTEGER, expires INTEGER);
        '''+tg.schema+bot_approval.SCHEMA+visits.SCHEMA+oidc_login.SCHEMA+invitations.SCHEMA+risk.SCHEMA+'''
        BEGIN IMMEDIATE;
        CREATE TABLE IF NOT EXISTS first_access_v1(name TEXT PRIMARY KEY);
        INSERT OR IGNORE INTO first_access_v1
          SELECT name FROM users WHERE lower(name) NOT IN ('mama_test','monsero_20')
          AND binding IS NOT NULL AND NOT EXISTS(SELECT 1 FROM first_access_v1 WHERE name='');
        INSERT OR IGNORE INTO first_access_v1 VALUES('');
        CREATE TRIGGER IF NOT EXISTS finish_first_access AFTER UPDATE OF pw,binding ON users
        BEGIN DELETE FROM first_access_v1 WHERE name=OLD.name; END;
        CREATE TRIGGER IF NOT EXISTS clear_first_access AFTER DELETE ON users
        BEGIN DELETE FROM first_access_v1 WHERE name=OLD.name; END;
        COMMIT;
        CREATE TRIGGER IF NOT EXISTS session_cleanup AFTER DELETE ON sessions
        BEGIN
          DELETE FROM tg_admin WHERE sid=OLD.id;
          DELETE FROM challenges WHERE scope=OLD.id AND purpose='bind';
        END;
        DELETE FROM sessions WHERE expires>CAST(strftime('%s','now') AS INTEGER)+900;
        DELETE FROM tg_admin WHERE NOT EXISTS (SELECT 1 FROM sessions WHERE id=tg_admin.sid);
        ''')


def catalog():
    check(time.time()-SNAP.stat().st_mtime < 30, 'Данные подписки временно недоступны.')
    return json.loads(SNAP.read_text())


def send(mail, purpose, code):
    cfg = delivery.config()
    msg = EmailMessage()
    msg['From'], msg['To'] = cfg['mail'], mail
    action = 'сброса пароля' if purpose == 'reset' else 'подтверждения почты'
    msg['Subject'] = 'LastVN · Код для ' + action
    msg.set_content(f'Код для {action} в LastVN — {code}.\nОн действует 10 минут. Никому его не сообщайте.\nЕсли вы не запрашивали код, проигнорируйте письмо.')
    delivery.deliver(msg,mail,cfg)


def send_question(reply, topic, body):
    cfg = delivery.config()
    recipient = cfg.get('support',cfg['mail'])
    msg = EmailMessage()
    msg['From'] = cfg['mail']
    msg['To'] = recipient
    msg['Reply-To'] = reply
    msg['Subject'] = 'LastVN · Вопрос · ' + topic
    msg.set_content(f'Почта для ответа (указана посетителем): {reply}\n\n{body}')
    delivery.deliver(msg,recipient,cfg)


def throttle(db, key, count, seconds):
    now = int(time.time())
    with db:
        db.execute('DELETE FROM limits WHERE expires<=?',(now,))
        db.execute('INSERT INTO limits VALUES(?,1,?) ON CONFLICT(k) DO UPDATE SET count=count+1',
                   (digest(key),now+seconds))
        check(db.execute('SELECT count FROM limits WHERE k=?',(digest(key),)).fetchone()[0]<=count,
              'Слишком много попыток. Попробуйте позже.')


def session(db, name):
    visits.signed(db,name)
    key = secrets.token_urlsafe(32)
    db.execute('INSERT INTO sessions VALUES(?,?,?)',(digest(key),name,int(time.time())+900))
    return {'screen':'profile'},key


def revoke_sessions(db,name):
    # Caller holds the transaction that verified ownership.
    db.execute('DELETE FROM bot_approval WHERE name=?',(name,))
    db.execute('DELETE FROM sessions WHERE name=?',(name,))
    db.execute('DELETE FROM tg_codes WHERE uid IN (SELECT uid FROM telegram WHERE name=?)',(name,))


def dashboard():
    return monitor.report(catalog(),health.snapshot())


def public_status(form):
    result = health.snapshot()
    result["ages"] = {k:int(max(0,time.monotonic()-health.results[k][1])) for k in ("de","ru") if k in health.results}
    if form.get('detail') == 'auth' and not PUBLIC_ONLY:
        try:
            uri = (DATA/'accounts.db').resolve().as_uri()+'?mode=ro'
            with closing(sqlite3.connect(uri, uri=True, timeout=0.25)) as db:
                db.execute('SELECT name FROM users LIMIT 0')
                db.execute('SELECT id FROM sessions LIMIT 0')
            result['auth'] = True
        except sqlite3.Error:
            result['auth'] = False
    return result


def deliver_limited(fn, *args):
    # Reserve two of the three workers for non-mail operations.
    check(MAIL_SLOT.acquire(timeout=1.5), 'Почта занята. Повторите запрос позже.')
    try:
        fn(*args)
    finally:
        MAIL_SLOT.release()


def run(db, form, cookie, ip, ua=''):
    op = form.get('op','')
    check(op not in ('register','tgregister','tglogin','telegram_begin'),'Регистрация закрыта. Обновите страницу для входа.')
    if PUBLIC_ONLY:
        check(op in ('status','question','presence','connection','share_connection'))
        cookie = ''
    if op=='auth_key':
        throttle(db,'auth-key:'+ip,60,60)
        return auth_box.issue(cookie),None
    if op=='session':
        row=db.execute('SELECT expires FROM sessions WHERE id=?',(digest(cookie),)).fetchone()
        return {'remaining':max(0,row[0]-time.time()) if row else 0,'generation':digest('view:'+cookie) if row else ''},None
    if op=='presence':
        visits.presence(db,form.get('browser',''),check)
        return {'ok':True},None
    if op in ('connection','share_connection'):
        return visits.public(db,form,ip,ua,check,throttle),None
    if op=='status':
        return health.snapshot(),None
    now = int(time.time())
    name = form.get('login','').strip()
    mail = form.get('email','').strip().lower()
    pw = form.get('password','')
    sid = digest(cookie)
    with db:
        for table in ('sessions','challenges'):
            db.execute(f'DELETE FROM {table} WHERE expires<=?',(now,))
    me = db.execute('SELECT users.*,sessions.expires FROM sessions JOIN users USING(name) WHERE id=? AND expires>?',(sid,time.time())).fetchone()
    if op in ('net_start','net_share','net_history'):
        import network_quality as net
        check(me,'Войдите заново.')
        if op=='net_history':
            return net.report(me['name']),None
        if op=='net_share':
            return net.share(form,sid,me['name'],check),None
        throttle(db,'net:'+me['name'],3,60)
        throttle(db,'net-global',30,60)
        grant=net.issue(sid,ip,me['expires']-time.time())
        check(grant,'Диагностика занята. Повторите позже.')
        return {'grant':grant},None
    if op=='logout_all':
        with db:
            db.execute('BEGIN IMMEDIATE')
            current=db.execute('SELECT name FROM sessions WHERE id=? AND expires>?',(sid,time.time())).fetchone()
            check(current,'Войдите заново.')
            revoke_sessions(db,current['name'])
        return {'screen':'login'},''
    if op in ('admin','visits','invitations','net_admin'):
        row = db.execute('SELECT uid FROM tg_admin WHERE sid=? AND expires>?',(sid,time.time())).fetchone()
        check(me and me['name']==tg.ADMIN and row and tg.authorized(sys.modules[__name__],db,row[0]),
              'Для просмотра повторно подтвердите вход через Telegram.')
        if op=='net_admin':
            import network_quality
            return network_quality.report(),None
        if op=='invitations':
            with db:invitations.expire(db)
            return {'items':[dict(r) for r in db.execute('SELECT target,status FROM portal_invites ORDER BY created DESC LIMIT 50')]},None
        if op=='visits':
            return visits.admin(db,form,check),None
        return dict(dashboard(),web=visits.stats(db)),None
    if op=='logout':
        with db:
            db.execute('DELETE FROM sessions WHERE id=?',(sid,))
        return {'screen':'login'},''
    if op=='me':
        if not me:
            return {'screen':'login','bot':tg.username,'telegram_login':bool(tg.username)},None
        out = dict(screen='profile',generation=digest('view:'+cookie),remaining=max(0,me['expires']-time.time()),login=me['name'],email=me['mail'],bot=tg.username,
                   telegram=bool(tg.linked(db,me['name'])))
        # Authentication and session revocation remain available during a data outage.
        try:
            item = catalog().get(me['name'])
            if me['name']==tg.ADMIN and tg.authorized(sys.modules[__name__],db,tg.owner()):
                out['admin'] = bool(db.execute('SELECT 1 FROM tg_admin WHERE sid=? AND uid=? AND expires>?',
                                               (sid,tg.owner(),time.time())).fetchone())
            if item and digest(item['token'])==me['binding'] and item['active']:
                out.update(url=SUB+item['token'],used=item['used'],uploaded=item['uploaded'],
                           quota=item['quota'],rate=item['rate'])
        except (Problem,OSError,ValueError,TypeError,KeyError,AttributeError):
            out.pop('admin',None)
            out['subscription_unavailable']=True
        return out,None
    throttle(db,'ip:'+ip,100,300)
    if op in ('tgbind','tgunlock'):
        return tg.verify(sys.modules[__name__],db,form,me,sid,ip)
    if op=='question':
        reply = form.get('reply','').strip().lower()
        body = form.get('question','').strip()
        topic = form.get('topic','')
        check(len(reply)<=254 and re.fullmatch(r'[a-z0-9._+%-]+@[a-z0-9.-]+\.[a-z]{2,63}',reply),
              'Проверьте адрес почты.')
        check(topic in ('Подключение','Личный кабинет','Подписка','Другое'),'Выберите тему.')
        check(5<=len(body)<=800,'Введите от 5 до 800 символов.')
        check(not re.search(r'/sub/|(?:vless|trojan)://',body,re.I),'Уберите личную ссылку из вопроса.')
        throttle(db,'question-ip:'+ip,6,600)
        throttle(db,'question-reply:'+reply,3,3600)
        throttle(db,'question-total',30,3600)
        try:
            deliver_limited(send_question,reply,topic,body)
        except Exception as exc:
            print('Question error',type(exc).__name__,flush=True)
            raise Problem('Письмо не отправлено. Повторите позже или напишите в Telegram.')
        return {'sent':True},None
    if op in ('bind','change'):
        check(me,'Войдите заново.')
        name = me['name']
    by_email=op in ('login','reset') and '@' in name
    if by_email:
        check(len(name)<=254)
        name=name.lower()
    else:
        check(LOGIN.fullmatch(name),'Логин — латинские буквы, цифры, точка, дефис или подчёркивание.')
    if by_email:
        matches=db.execute('SELECT * FROM users WHERE mail=? COLLATE NOCASE LIMIT 2',(name,)).fetchall()
        user=matches[0] if len(matches)==1 else None
        if user:
            name=user['name']
    else:
        user = db.execute('SELECT * FROM users WHERE name=?',(name,)).fetchone()
    if op=='activate' or (op=='login' and pw=='1111'):
        throttle(db,'first-access:'+ip,15,300)
        check(not by_email and pw=='1111' and name.casefold() not in ('mama_test','monsero_20'))
        if op=='login':
            # No account lookup result, session or subscription is disclosed here.
            return {'screen':'activate'},None
        proof=form.get('link','').strip().encode()
        def verify_subscription():
            item=catalog().get(name)
            check(item and item.get('active') and item.get('token') and any(
                hmac.compare_digest(proof,(base+item['token']).encode()) for base in (SUB,LEGACY_SUB)))
            return digest(item['token'])
        binding=verify_subscription()
        salt,hashed=new_password(form.get('next',''))
        with db:
            db.execute('BEGIN IMMEDIATE')
            check(verify_subscription()==binding)
            current=db.execute('SELECT binding,mail FROM users WHERE name=?',(name,)).fetchone()
            linked=db.execute('SELECT 1 FROM telegram WHERE name=?',(name,)).fetchone()
            if current:
                check(current['binding']==binding and db.execute(
                    'SELECT 1 FROM first_access_v1 WHERE name=?',(name,)).fetchone())
                check(not current['mail'] and not linked,
                      'У аккаунта уже есть привязка. Войдите через Telegram или восстановите пароль по почте.')
                db.execute('UPDATE users SET salt=?,pw=? WHERE name=?',(salt,hashed,name))
            else:
                check(not linked)
                db.execute('INSERT INTO users(name,salt,pw,binding) VALUES(?,?,?,?)',(name,salt,hashed,binding))
            revoke_sessions(db,name)
            db.execute('DELETE FROM challenges WHERE name=?',(name,))
            db.execute('DELETE FROM sessions WHERE id=?',(sid,))
            return session(db,name)
    if op in ('login','change'):
        throttle(db,'password:'+name,10,300)
        if op=='login':
            actual = password(pw,user['salt'] if user else b'A2ID'+bytes(16))
            check(user and hmac.compare_digest(actual,user['pw']))
            with db:
                db.execute('BEGIN IMMEDIATE')
                check(db.execute('SELECT 1 FROM users WHERE name=? AND pw=?',(name,actual)).fetchone())
                db.execute("DELETE FROM sessions WHERE id=?",(sid,))
                return session(db,name)
        check(hmac.compare_digest(password(pw,user['salt']),user['pw']))
        salt, hashed = new_password(form.get('next',''))
        with db:
            db.execute('BEGIN IMMEDIATE')
            check(db.execute('SELECT 1 FROM sessions WHERE id=? AND name=? AND expires>?',(sid,name,time.time())).fetchone())
            check(db.execute('UPDATE users SET salt=?,pw=? WHERE name=? AND pw=?',
                             (salt,hashed,name,user['pw'])).rowcount)
            revoke_sessions(db,name)
            db.execute('DELETE FROM challenges WHERE name=?',(name,))
            return session(db,name)

    check(op in ('bind','reset'))
    if op=='bind':
        throttle(db,'password:'+name,10,300)
        check(not user['mail'] and hmac.compare_digest(password(pw,user['salt']),user['pw']))
    if op=='reset':
        mail = user['mail'] if user and user['mail'] else ''
    else:
        check(len(mail)<=254 and re.fullmatch(r'[a-z0-9._+%-]+@[a-z0-9.-]+\.[a-z]{2,63}',mail),
              'Проверьте адрес почты.')
        check(not db.execute('SELECT 1 FROM users WHERE mail=? COLLATE NOCASE',(mail,)).fetchone(),'Эта почта уже привязана.')
    scope = sid if op=='bind' else ''
    challenge = form.get('challenge','')
    if not challenge:
        throttle(db,'issue:'+op+':'+name,1,60)
        throttle(db,'mail:'+(mail or name),5,3600)
        throttle(db,'global-mail',60,3600)
        token = secrets.token_urlsafe(32)
        code = f'{secrets.randbelow(1000000):06}'
        if mail:
            try:
                deliver_limited(send,mail,op,code)
            except Exception as exc:
                print('MAIL_FAILED',op,type(exc).__name__,flush=True)
                raise Problem('Сервис авторизации не отвечает') from None
            with db:
                db.execute('DELETE FROM challenges WHERE purpose=? AND name=?',(op,name))
                db.execute('INSERT INTO challenges VALUES(?,?,?,?,?,?,5,?)',
                           (digest(token),op,name,mail,digest(token+code),int(time.time())+600,scope))
        # Keep reset responses indistinguishable for unknown and unbound logins.
        message = 'Если почта привязана к аккаунту, на неё придёт код.' if op=='reset' else 'Код отправлен на почту'
        return {'screen':'verify','challenge':token,'message':message},None
    row = db.execute('SELECT * FROM challenges WHERE id=? AND purpose=? AND name=? AND mail=? AND scope=?',
                     (digest(challenge),op,name,mail,scope)).fetchone()
    check(row and row['tries']>0,EXPIRED)
    with db:
        check(db.execute('UPDATE challenges SET tries=tries-1 WHERE id=? AND tries>0',(row['id'],)).rowcount,EXPIRED)
    check(hmac.compare_digest(digest(challenge+form.get('code','')),row['secret']),EXPIRED)
    if op!='bind':
        salt,hashed = new_password(form.get('next',''))
    with db:
        check(db.execute('DELETE FROM challenges WHERE id=? AND expires>?',(row['id'],time.time())).rowcount,EXPIRED)
        if op=='bind':
            check(db.execute('SELECT 1 FROM sessions WHERE id=? AND name=? AND expires>?',(sid,name,time.time())).fetchone())
            check(db.execute('UPDATE users SET mail=? WHERE name=? AND mail IS NULL AND pw=?',
                             (mail,name,user['pw'])).rowcount)
            return {'screen':'profile'},None
        else:
            check(db.execute('UPDATE users SET salt=?,pw=? WHERE name=? AND mail=?',(salt,hashed,name,mail)).rowcount)
            revoke_sessions(db,name)
            db.execute('DELETE FROM challenges WHERE name=?',(name,))
            return {'screen':'login','message':'Пароль изменён. Войдите заново.'},''


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def account(self,data,cookie,cookies):
        with LOCK, closing(connect()) as db:
            check(data.get('op') not in auth_box.OPS,'Обновите страницу для защищённого входа.')
            if cookie and data.get('op') not in ('presence','connection','question','share_connection'):
                proof=cookies[risk.COOKIE].value if risk.COOKIE in cookies else ''
                if not risk.valid(db,cookie,proof,self.headers):
                    cookie=''
            if data.get('op')=='sealed':
                try:
                    data=auth_box.unwrap(data['jwe'],cookie)
                except Exception:
                    raise Problem('Запрос устарел или повреждён. Повторите вход.') from None
            ip=self.headers.get('X-Real-IP','local')
            op=data.get('op')
            if op in ('login','activate'):
                check(data.pop('policy',None)=='read-v1','Отметьте ознакомление с политикой обработки данных.')
            result,key=run(db,data,cookie,ip,self.headers.get('User-Agent',''))
            if key:
                self.proof=risk.bind(db,key,self.headers)
            return result,key

    def session_headers(self,key):
        age=900 if key else 0
        for name,value in ((COOKIE,key),(risk.COOKIE,self.proof if key else '')):
            self.send_header('Set-Cookie',f'{name}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={age}')

    def do_GET(self):
        self.send_error(404)

    def do_POST(self):
        if self.path=='/network-test/' and not PUBLIC_ONLY:
            import network_quality
            cookies = SimpleCookie(self.headers.get('Cookie',''))
            return network_quality.transfer(self,cookies[COOKIE].value if COOKIE in cookies else '')
        key = browser = None
        try:
            allowed = ('https://lastvn.ru','https://lastvn.ru:19443')
            if not delivery.source():
                allowed += (HOST,HOST+':19443')
            check(self.path=='/account/' and self.headers.get('Origin') in allowed
                  and self.headers.get('Sec-Fetch-Site','same-origin')=='same-origin'
                  and self.headers.get_content_type()=='application/json')
            size = int(self.headers.get('Content-Length','0'))
            check(0<size<=4096)
            data = json.loads(self.rfile.read(size))
            check(isinstance(data,dict) and all(isinstance(v,str) for v in data.values()))
            cookies = SimpleCookie(self.headers.get('Cookie',''))
            cookie = cookies[COOKIE].value if COOKIE in cookies else ''
            if data.get('op')=='shop_order':
                check(not PUBLIC_ONLY and self.headers.get('Origin')=='https://lastvn.ru')
                with closing(connect()) as db:
                    result=tg.store.submit(sys.modules[__name__],tg,db,data,self.headers.get('X-Real-IP','local'))
            elif data.get('op') in ('approval_begin','approval_poll','approval_cancel'):
                check(not PUBLIC_ONLY and self.headers.get('Origin')=='https://lastvn.ru')
                previous = cookies[bot_approval.COOKIE].value if bot_approval.COOKIE in cookies else ''
                with closing(connect()) as db:
                    check(not db.execute('SELECT 1 FROM sessions WHERE id=? AND expires>?',
                                         (digest(cookie),time.time())).fetchone(),'Вы уже вошли. Обновите страницу.')
                    if data['op']=='approval_begin':
                        result,browser=bot_approval.begin(sys.modules[__name__],db,data,self.headers.get('X-Real-IP','local'),previous)
                    else:
                        result,key=bot_approval.poll(sys.modules[__name__],db,data,previous)
                        if key:
                            self.proof=risk.bind(db,key,self.headers)
            elif data.get('op')=='status':
                result = public_status(data)
            else:
                result,key = self.account(data,cookie,cookies)
            status = 200
        except Problem as exc:
            status,result = 400,{'error':str(exc)}
        except Exception as exc:
            print('Portal error', type(exc).__name__,flush=True)
            status,result = 503,{'error':'Запрос не выполнен. Попробуйте позже или напишите администратору.'}
        body = json.dumps(result,ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header('Content-Type','application/json; charset=utf-8')
        self.send_header('Cache-Control','no-store')
        self.send_header('Strict-Transport-Security','max-age=86400')
        self.send_header('X-Content-Type-Options','nosniff')
        if browser:
            self.send_header('Set-Cookie',f'{bot_approval.COOKIE}={browser}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=120')
        if key is not None:
            self.session_headers(key)
        self.send_header('Content-Length',str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Server(socketserver.ThreadingMixIn,socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 64

    def __init__(self,*args,**kwargs):
        # Bound worker threads below systemd TasksMax=48. Keep the existing
        # three account slots and single mail slot independent from static GETs.
        self.workers = threading.BoundedSemaphore(24)
        super().__init__(*args,**kwargs)

    def process_request(self,request,client_address):
        if not self.workers.acquire(timeout=0.25):
            try:
                request.settimeout(0.25)
                request.sendall(b'HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\nCache-Control: no-store\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
            finally:
                self.shutdown_request(request)
            return
        try:
            request.settimeout(5)
            super().process_request(request,client_address)
        except BaseException:
            self.workers.release()
            raise

    def process_request_thread(self,request,client_address):
        try:
            super().process_request_thread(request,client_address)
        finally:
            self.workers.release()


if __name__=='__main__':
    OIDC=None
    init()
    threading.Thread(target=risk.cleanup,args=(connect,),daemon=True).start()
    visits.start_cleanup(connect)
    health.start()
    PUBLIC_ONLY = sys.argv[1:] == ['--public-only']
    if not PUBLIC_ONLY:
        import network_quality
        threading.Thread(target=network_quality.observe,daemon=True).start()
        tg.start(sys.modules[__name__])
    path = Path('/run/lastvn-portal/http.sock')
    path.unlink(missing_ok=True)
    with Server(str(path),Handler) as server:
        path.chmod(0o660)
        server.serve_forever()
