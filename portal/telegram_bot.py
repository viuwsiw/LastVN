"""Private Telegram conversations only. No incoming network listener."""
import delivery
import invitations
import manager
import visits
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import threading
import time
from contextlib import closing
from pathlib import Path

ADMIN = 'mama_test'
OWNER = Path('/etc/lastvn-telegram/admin')
token = username = ''
schema = """
CREATE TABLE IF NOT EXISTS telegram(name TEXT PRIMARY KEY, uid INTEGER UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS tg_codes(uid INTEGER PRIMARY KEY, secret TEXT UNIQUE, expires INTEGER);
CREATE TABLE IF NOT EXISTS tg_admin(sid TEXT PRIMARY KEY, uid INTEGER, expires INTEGER);
"""


def owner():
    try:
        value = int(OWNER.read_text())
        return value if value>0 else None
    except (OSError,ValueError):
        return None


def qr_png(url):
    from io import BytesIO
    import qrcode
    stream = BytesIO()
    qrcode.make(url, box_size=10, border=4).save(stream, format='PNG')
    return stream.getvalue()


def photo_form(fields):
    boundary = secrets.token_hex(24)
    parts = []
    for key,value in fields.items():
        header = f'Content-Disposition: form-data; name="{key}"'
        if key == 'photo':
            header += '; filename="incy.png"\r\nContent-Type: image/png'
        else:
            value = (value if isinstance(value,str) else json.dumps(value)).encode()
        parts.append(f'--{boundary}\r\n{header}\r\n\r\n'.encode()+value+b'\r\n')
    return b''.join(parts)+f'--{boundary}--\r\n'.encode(), 'multipart/form-data; boundary='+boundary


def incy(a,db,uid,action,target,back):
    row = db.execute('SELECT name,binding FROM telegram JOIN users USING(name) WHERE uid=?',
                     (uid,)).fetchone()
    item = row and a.catalog().get(row['name'])
    key = item and item.get('token')
    if not (key and item.get('active') and a.digest(key)==row['binding']
            and re.fullmatch('[a-zA-Z0-9_-]{1,200}',key)):
        return screen(uid,target,'INCY · Нет действующей подписки. Проверьте привязку в кабинете.',back)
    url = a.SUB + key
    rows = [[('Скопировать ссылку', {'copy_text': {'text':url}})],
            [('Получить QR-код','incy_qr')]] + back
    if action=='incy_qr':
        try:
            return call(token,'sendPhoto',chat_id=uid,protect_content=True,photo=qr_png(url),
                        caption='Отсканируйте код в INCY на другом устройстве. Никому его не передавайте.')
        except Exception as exc:
            print('Telegram QR failed',type(exc).__name__,flush=True)
            return screen(uid,target,'QR-код недоступен. Скопируйте ссылку и вставьте её в INCY.',rows)
    return screen(uid,target,'Подписка INCY\n\nСкопируйте ссылку и добавьте её в INCY из буфера обмена. '
                  'Для другого устройства откройте QR-код.\n\nСсылка и код дают доступ к подписке. Не делитесь ими.',rows)


def call(key, method, **body):
    c = http.client.HTTPSConnection('api.telegram.org',source_address=delivery.source(),timeout=30 if method=='getUpdates' else 2 if method=='answerCallbackQuery' else 8)
    try:
        payload,kind = photo_form(body) if method=='sendPhoto' else (json.dumps(body),'application/json')
        c.request('POST','/bot'+key+'/'+method,payload,{'Content-Type':kind})
        r = c.getresponse()
        data = json.loads(r.read())
        if not data['ok']:
            print('Telegram API',method,'status',r.status,flush=True)
            raise RuntimeError('Telegram API unavailable')
        return data['result']
    finally:
        c.close()


def secret(code):
    return hmac.new(token.encode(),code.encode(),hashlib.sha256).hexdigest()


def issue(a,db,uid,purpose=""):
    a.throttle(db,'tg-issue:'+str(uid),5,300)
    code = secrets.token_hex(6).upper()
    with db:
        db.execute('DELETE FROM tg_codes WHERE expires<=?',(time.time(),))
        db.execute('INSERT OR REPLACE INTO tg_codes VALUES(?,?,?)',(uid,secret(purpose+code),int(time.time())+300))
    return code


def login(a,db,form,ip):
    a.check(token and username and not a.PUBLIC_ONLY)
    a.throttle(db,'tg-login:'+ip,8,300)
    a.throttle(db,'tg-login-global',100,300)
    code=form.get('code','').strip().upper()
    a.check(re.fullmatch('[0-9A-F]{12}',code),a.EXPIRED)
    with db:
        db.execute('BEGIN IMMEDIATE')
        row=db.execute('SELECT name,uid FROM tg_codes JOIN telegram USING(uid) JOIN users USING(name) '
                       'WHERE secret=? AND expires>?',(secret('login:'+code),time.time())).fetchone()
        a.check(row,a.EXPIRED)
        db.execute('DELETE FROM tg_codes WHERE uid=?',(row['uid'],))
        return a.session(db,row['name'])


def linked(db,name):
    row = db.execute('SELECT uid FROM telegram WHERE name=?',(name,)).fetchone()
    return row and row[0]


def authorized(a,db,uid):
    if not uid or uid!=owner() or linked(db,ADMIN)!=uid:
        return False
    item = a.catalog().get(ADMIN)
    return bool(item and item['active'] and db.execute('SELECT 1 FROM users WHERE name=? AND binding=?',
                (ADMIN,a.digest(item['token']))).fetchone())


def verify(a,db,form,me,sid,ip):
    op = form['op']
    signup = op=='tgregister'
    a.check(token and username and (signup or me),'Войдите заново или проверьте доступность бота.')
    name = form.get('login','').strip() if signup else me['name']
    a.check(a.LOGIN.fullmatch(name))
    a.throttle(db,'tg-ip:'+ip,10,300)
    a.throttle(db,'tg-name:'+name,8,300)
    a.throttle(db,'tg-verify',100,300)
    pw = form.get('password','')
    if signup:
        a.check(name.lower()!=ADMIN and name not in a.catalog() and not db.execute(
            'SELECT 1 FROM users WHERE name=?',(name,)).fetchone(),'Логин занят. Выберите «Войти».')
        salt,hashed = a.new_password(pw)
    elif op=='tgbind':
        a.check(hmac.compare_digest(a.password(pw,me['salt']),me['pw']))
    with db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT uid FROM tg_codes WHERE secret=? AND expires>?',
                         (secret(form.get('code','').strip().upper()),time.time())).fetchone()
        a.check(row,a.EXPIRED)
        uid = row[0]
        if not signup:
            a.check(db.execute('SELECT 1 FROM sessions JOIN users USING(name) WHERE id=? AND name=? AND pw=? AND expires>?',
                              (sid,name,me['pw'],time.time())).fetchone())
        if op!='tgunlock':
            a.check(owner(),'Администратор ещё настраивает Telegram. Попробуйте позже.')
            a.check((name==ADMIN)==(uid==owner()),'Проверьте Telegram ID администратора на сервере.')
            a.check(not db.execute('SELECT 1 FROM telegram WHERE uid=? OR name=?',(uid,name)).fetchone(),
                    'Telegram уже привязан.')
            if signup:
                db.execute('INSERT INTO users VALUES(?,?,?,NULL,NULL)',(name,salt,hashed))
            db.execute('INSERT INTO telegram VALUES(?,?)',(name,uid))
        if name==ADMIN or op=='tgunlock':
            a.check(name==ADMIN and authorized(a,db,uid))
            db.execute('DELETE FROM tg_admin WHERE expires<=?',(time.time(),))
            db.execute('INSERT OR REPLACE INTO tg_admin SELECT id,?,expires FROM sessions WHERE id=?',(uid,sid))
        db.execute('DELETE FROM tg_codes WHERE uid=?',(uid,))
        return a.session(db,name) if signup else ({'screen':'profile'},None)


def summary(d,tab):
    val = lambda k,s='': str(d[k])+s if k in d else '—'
    lines = ['LastVN  ·  DE   '+(time.strftime('%H:%M:%S UTC',time.gmtime(d['stamp'])) if 'stamp' in d else 'нет замера')]
    if tab in ('live','nodes'):
        for k,title in [('de','Германия'),('ru','Россия'),('mail','Авторизация')]:
            lines.append({True:'🟢',False:'🔴',None:'⚪'}[d['nodes'][k]]+' '+title)
        lines.append('Соединения QoS   '+val('connections'))
    if tab in ('live','nodes'):
        lines += ['CPU   '+val('cpu','%')+'    RAM   '+val('ram','%'),
                  '↓ RX   '+val('rx',' Мбит/с'),'↑ TX   '+val('tx',' Мбит/с'),
                  'Канал по настройке   '+val('link',' Мбит/с'),'Пул QoS   '+val('pool',' Мбит/с')]
    if tab in ('live','users','counts'):
        lines += ['С трафиком QoS   '+val('active'),'Подключены QoS   '+val('connected'),
                  'Доступ разрешён   '+val('enabled'),'Всего подписок   '+val('total')]
    return '\n'.join(lines)


def handle(a,db,update):
    cb = update.get('callback_query')
    msg = cb.get('message',{}) if cb else update.get('message',{})
    uid = (cb or msg).get('from',{}).get('id')
    chat = msg.get('chat',{})
    if not uid or chat.get('type')!='private' or chat.get('id')!=uid:
        return
    action = cb.get('data','') if cb else msg.get('text','').strip()
    if cb:
        try:
            call(token,'answerCallbackQuery',callback_query=cb['id'])
        except Exception as exc:
            print('Telegram callback acknowledgement failed',type(exc).__name__,flush=True)
    try:
        dispatch(a,db,uid,action,cb,msg)
    except Exception as exc:
        print('Telegram dispatch failed',type(exc).__name__,flush=True)
        call(token,'sendMessage',chat_id=uid,text='Не удалось показать результат. Откройте /start и проверьте состояние перед повтором.')


def screen(uid, msg, text, rows):
    keyboard = [[dict(text=t, **v) if isinstance(v,dict) else dict(text=t, url=v) if v.startswith('https://') else
                 dict(text=t, callback_data=v) for t,v in row] for row in rows]
    body = dict(chat_id=uid, text=text, reply_markup=dict(inline_keyboard=keyboard),
                link_preview_options={'is_disabled': True})
    if msg and msg.get('message_id'):
        if msg.get('text') == text and msg.get('reply_markup') == body['reply_markup']:
            return
        try:
            call(token,'editMessageText',message_id=msg['message_id'],**body)
            return
        except Exception as exc:
            print('Telegram edit failed',type(exc).__name__,flush=True)
    call(token,'sendMessage',protect_content=True,**body)


def limits(a, name, binding):
    def gib(value):
        if value is None:
            return 'нет данных'
        if 0 < value < 2**30 / 100:
            return '< 0,01 ГиБ'
        return f'{value / 2**30:.2f} ГиБ'.replace('.', ',')

    try:
        item = a.catalog().get(name)
        if not item or not item['token'] or not binding or a.digest(item['token']) != binding:
            return 'Лимиты недоступны. Проверьте привязку подписки в кабинете.'
        quota, used, rate = item['quota'], item['used'], item['rate']
        speed = f'{rate} Мбит/с' if rate else 'без личного лимита'
        lines = ['Доступ активен' if item['active'] else 'Доступ отключён',
                 '⚡ Скорость · ' + speed,
                 'Квота скачивания · ' + (gib(quota) if quota else 'безлимит'),
                 '↓ Скачано · ' + gib(used)]
        if quota:
            lines.append('Осталось · ' + gib(max(0, quota - used) if used is not None else None))
        lines.append('↑ Отправлено · ' + gib(item.get('uploaded')))
        return '\n'.join(lines)
    except (a.Problem, OSError, ValueError, TypeError, KeyError, AttributeError):
        return 'Лимиты временно недоступны. Попробуйте обновить данные позже.'


def account(name, admin, invites, stats):
    rows = [[('Открыть кабинет', 'https://lastvn.ru/')]]
    if name:
        text = f'LastVN · Мой аккаунт\n\n{name}\n{stats}'
        rows.insert(0,[('Подписка INCY','incy')])
        rows.insert(0,[('↻ Обновить лимиты','account')])
        if invites:
            rows.append([('Пригласить', '/invite'), ('Мои заявки', '/invites')])
        rows.append([('Вход и безопасность', 'security')])
    else:
        text = ('LastVN · Привязка Telegram\n\n1. Войдите в кабинет по паролю.\n'
                '2. Откройте привязку Telegram.\n3. Получите код здесь и введите его в кабинете.')
        rows.append([('Код привязки', 'code'), ('Мой ID', '/id')])
    if admin:
        rows.append([('‹ Админ-панель', 'live')])
    return text, rows


def dashboard(d, tab, invites):
    if tab != 'live':
        return summary(d,tab), [[('↻ Обновить',tab)], [('‹ Админ-панель','live')]]
    nodes = d['nodes']
    status = '  '.join({True:'🟢',False:'🔴',None:'⚪'}[nodes[k]]+' '+title
                      for k,title in [('de','DE'),('ru','RU'),('mail','Вход')])
    stamp = time.strftime('%H:%M UTC',time.gmtime(d['stamp'])) if 'stamp' in d else 'нет замера'
    text = (f'LastVN · Админ-панель\n{status}\n\n'
            f'С трафиком QoS  {d.get("active","—")}   ·   Подписок  {d.get("total","—")}\n'
            f'Сервер DE  ·  CPU {d.get("cpu","—")}%   RAM {d.get("ram","—")}%\n'
            f'Последний замер · {stamp}')
    rows = [[('Пользователи','m:list')]]
    if invites:
        rows[0].append(('Заявки','/requests'))
    rows += [[('📶 Сессии VPN','m:sessions:0')], [('Серверы','nodes'),('Статистика','counts')],
             [('🌐 Сайт','web'),('↻ Обновить','live')], [('Мой аккаунт','account')]]
    return text, rows


def dispatch(a,db,uid,action,cb,msg):
    # A new command or another menu cancels any unfinished text input.
    if cb or action.startswith('/'):
        manager.waiting.pop(uid,None)
        if db is not None:
            with db:
                db.execute('DELETE FROM portal_prompt WHERE uid=?',(uid,))
    target = msg if cb and msg.get('has_protected_content') else None
    back = [[('‹ Мой аккаунт','account')]]
    if cb and action in ('incy','incy_qr'):
        return incy(a,db,uid,action,target,back)
    if (not cb and action in ('/start login','/login')) or (cb and action=='login_code'):
        if not db.execute('SELECT 1 FROM telegram JOIN users USING(name) WHERE uid=?',(uid,)).fetchone():
            text='Telegram не привязан. Войдите по паролю на lastvn.ru и привяжите Telegram в кабинете.'
        else:
            try:
                code=issue(a,db,uid,'login:')
                text=f'Код входа в LastVN: {code}\nДействует 5 минут. Введите только на https://lastvn.ru. Никому не передавайте код.'
            except a.Problem:
                text='Слишком много попыток. Попробуйте через 5 минут.'
        return screen(uid,target,text,back)
    if invitations.handle(a,db,uid,action,cb,target):
        return
    admin = False
    try:
        try:
            admin = authorized(a,db,uid)
        except (a.Problem,OSError,ValueError):
            if action not in ('/id','code','/code','/start verify','account','security','/logout_all','logout_all','logout_confirm'):
                raise a.Problem('Сервис временно недоступен. Попробуйте позже.')
        web = action=='/web' or bool(cb and re.fullmatch(r'web(?::[0-9]{1,6})?',action))
        if not admin and (web or action in ('/admin','/start admin','live','nodes','users','counts') or action.startswith('m:')):
            raise a.Problem('Доступ к управлению закрыт.')
        if admin and action not in ('/admin','/start admin'):
            output = visits.bot_report(db,action) if web else manager.menu(a,uid,'m:list' if cb and action=='users' else action,bool(cb))
            if output:
                text, rows = output
                if text is not None:
                    screen(uid,target,text,rows)
                return
        rows = back
        if action=='/id':
            text = 'Ваш Telegram ID — '+str(uid)
        elif action in ('code','/code','/start verify'):
            text = 'Код привязки LastVN на 5 минут\n'+issue(a,db,uid)+'\nНикому не сообщайте код. Вводите его только на сайте LastVN.'
        elif action=='security':
            text = 'Вход и безопасность\n\nДля входа на сайт выберите «Код входа». Для подтверждения аккаунта в кабинете — «Код привязки». Коды действуют 5 минут.'
            rows = [[('Код входа','login_code'),('Код привязки','code')],[('Мой ID','/id')],[('Выйти на всех устройствах','logout_all')]]+back
        elif action in ('logout_all','/logout_all'):
            text = 'Завершить все сеансы на сайте?\n\nНа каждом устройстве придётся войти заново. VPN продолжит работать.'
            rows = [[('Завершить сеансы','logout_confirm')],[('Отмена','account')]]
        elif cb and action=='logout_confirm':
            with db:
                db.execute('BEGIN IMMEDIATE')
                linked_user=db.execute('SELECT name FROM telegram WHERE uid=?',(uid,)).fetchone()
                if linked_user:
                    a.revoke_sessions(db,linked_user[0])
            text='Все сеансы на сайте завершены. VPN продолжает работать.' if linked_user else 'Сначала привяжите Telegram в личном кабинете.'
        elif admin and action!='account':
            tab = action if action in ('counts','nodes') else 'live'
            text, rows = dashboard(a.dashboard(),tab,a.OIDC)
        else:
            row = db.execute('SELECT name,binding FROM telegram LEFT JOIN users USING(name) WHERE uid=?',(uid,)).fetchone()
            stats = limits(a,row[0],row[1]) if row else ''
            text, rows = account(row and row[0],admin,a.OIDC,stats)
    except a.Problem as exc:
        text, rows = str(exc), back
    screen(uid,target,text,rows)


def poll(a):
    global username
    offset = 0
    while True:
        try:
            if not username:
                username = call(token,'getMe')['username']
                print('LASTVN_BOT_READY',flush=True)
            for update in call(token,'getUpdates',offset=offset,timeout=20,allowed_updates=['message','callback_query']):
                offset = update['update_id']+1
                try:
                    with closing(a.connect()) as db:
                        handle(a,db,update)
                except Exception as exc:
                    print('Telegram update failed',type(exc).__name__,flush=True)
        except Exception as exc:
            print('Telegram polling',type(exc).__name__,flush=True)
            time.sleep(4)


def start(a):
    global token
    path = Path(os.environ.get('CREDENTIALS_DIRECTORY','/run/credentials/lastvn-portal.service'))/'bot.token'
    if path.is_file():
        token = path.read_text().strip()
        threading.Thread(target=poll,args=(a,),daemon=True).start()
