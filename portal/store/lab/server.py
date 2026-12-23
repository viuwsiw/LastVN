"""Loopback-only store integration lab. No production delivery, tokens or VPN writes."""
from contextlib import closing
from pathlib import Path
import hmac
import re
import secrets
import sqlite3
from flask import Flask, request, jsonify, abort
from psycopg.rows import dict_row
import portal
from store import pg, ITEMS
from .build import HERE, render

SID = 'shop_lab_session'
BROWSER = 'shop_lab_browser'
ROOT = HERE.parents[1]
DENIED = 'Проверьте данные для входа.'


def create_app(folder, deliver, *, bot_name):
    if not re.fullmatch(r'[A-Za-z0-9_]{2,29}bot',bot_name,re.I):
        raise ValueError('Invalid bot name')
    folder = Path(folder).resolve()
    app = Flask(__name__)
    app.config.update(MAX_CONTENT_LENGTH=4096, TRUSTED_HOSTS=['127.0.0.1','localhost'])
    secret = secrets.token_bytes(32)
    markup = render(connected=True)
    source = (folder/'fixture.db').as_uri()+'?mode=ro'

    def database():
        return pg.connect((folder/'shop.pg').read_text().strip(),folder/'socket',row_factory=dict_row)

    def existing(login):
        field = 'mail = ? COLLATE NOCASE' if '@' in login else 'name = ?'
        with closing(sqlite3.connect(source,uri=True)) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute('SELECT name,salt,pw,uid FROM users LEFT JOIN telegram USING(name) WHERE '+field+
                              ' LIMIT 2',(login,)).fetchall()
            return rows[0] if len(rows)==1 else None

    def sign(value):
        return hmac.digest(secret,value.encode(),'sha256').hex()

    def number_for(ticket):
        return f"{int(sign('number:'+ticket)[:8],16)%10000:04}"

    def claim(uid, ticket):
        with database() as db:
            if not db.execute("""UPDATE shop_challenges SET telegram_id=%s
                WHERE proof=%s AND kind='link' AND telegram_id IS NULL
                AND decision IS NULL AND expires>now()""",(uid,sign(ticket))).rowcount:
                return False
        deliver('link',uid,number_for(ticket),ticket)
        return True
    app.claim = claim

    # Only the trusted bot adapter calls this. No browser route accepts a Telegram ID.
    def decide(uid, ticket, approve):
        with database() as db:
            return db.execute("""UPDATE shop_challenges SET decision=%s,telegram_id=%s
                WHERE proof=%s AND decision IS NULL AND expires>now()
                AND kind IN ('link','approve') AND telegram_id=%s""",
                (approve,uid,sign(ticket),uid)).rowcount==1
    app.decide = decide

    @app.after_request
    def headers(response):
        response.headers.update({'Cache-Control':'private, no-store','Referrer-Policy':'no-referrer',
            'X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data: 'self'; font-src data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"})
        return response

    @app.get('/')
    @app.get('/shop')
    def shop():
        return markup

    @app.get('/vpn')
    def vpn():
        return (ROOT/'index.html').read_text()

    @app.get('/policy')
    def policy():
        return (ROOT/'policy.html').read_text()

    @app.post('/account/')
    def account():
        # Information-only mirror. Shop cookies never authorize the portal.
        if request.is_json and request.json.get('op')=='me':
            return jsonify(screen='login')
        return jsonify(error='На стенде доступен только информационный раздел.'),403

    def fail(message=DENIED):
        return jsonify(error=message),400

    def cookie(body,name,value,ttl):
        res=jsonify(body)
        res.set_cookie(name,value,httponly=True,samesite='Strict',secure=request.is_secure,
                       path='/shop-api',max_age=ttl)
        return res

    def vpn_stamp(nonce,user):
        return sign('vpn:'+nonce+':'+user['name']+':'+user['salt'].hex())

    def finish(db,member,sid,user=None):
        token=secrets.token_urlsafe(32)
        if user:
            token+='.'+vpn_stamp(token,user)
        db.execute('DELETE FROM shop_sessions WHERE sid=%s OR expires<=now()',(sid,))
        db.execute("INSERT INTO shop_sessions VALUES(%s,%s,now()+interval '15 minutes')",
                   (sign(token),member))
        return cookie(dict(ok=True),SID,token,900)

    def provision(db,login):
        return db.execute("""INSERT INTO shop_members(vpn_name) VALUES(%s)
            ON CONFLICT(vpn_name) DO NOTHING RETURNING id""",(login,)).fetchone() or db.execute(
            'SELECT id FROM shop_members WHERE vpn_name=%s',(login,)).fetchone()

    @app.post('/shop-api')
    def api():
        if request.headers.get('Origin')!=request.host_url.rstrip('/') or not request.is_json:
            abort(403)
        data=request.json
        if not isinstance(data,dict) or not all(isinstance(v,str) and len(v)<=254 for v in data.values()):
            return fail()
        op=data.get('op')
        login=data.get('login','').strip()
        token=request.cookies.get(SID,'')
        sid=sign(token)
        browser=request.cookies.get(BROWSER,'')
        with database() as db,db.transaction():
            member=db.execute("""SELECT m.* FROM shop_members m JOIN shop_sessions s ON m.id=s.member
                WHERE s.sid=%s AND s.expires>now()""",(sid,)).fetchone()
            if op=='logout':
                db.execute('DELETE FROM shop_sessions WHERE sid=%s',(sid,))
                db.execute('DELETE FROM shop_challenges WHERE browser=%s',(sign(browser),))
                return cookie(dict(ok=True),SID,'',0)
            if member and member['vpn_name']:
                user=existing(member['vpn_name'])
                nonce,_,stamp=token.partition('.')
                if not user or not hmac.compare_digest(stamp,vpn_stamp(nonce,user)):
                    db.execute('DELETE FROM shop_sessions WHERE sid=%s',(sid,))
                    member=None
            if op=='vpnSubscription':
                if not member or not member['vpn_name'] or set(data)!={'op'}:
                    abort(403)
                with closing(sqlite3.connect(source,uri=True)) as catalog:
                    plan=catalog.execute("""SELECT ends,used_gib,quota_gib,token FROM vpn_catalog
                        WHERE name=? AND active=1 AND ends>unixepoch()""",(member['vpn_name'],)).fetchone()
                if not plan:
                    return fail('Активной подписки нет.')
                return jsonify(ends=plan[0]*1000,used=plan[1],quota=plan[2],
                               url='https://example.invalid/sub/'+plan[3])
            if op=='me':
                if not member:
                    return jsonify(user=None)
                plans=db.execute("""SELECT sku,extract(epoch from starts)::bigint*1000 AS start,
                    extract(epoch from ends)::bigint*1000 AS "end" FROM shop_plans
                    WHERE member=%s ORDER BY id DESC""",(member['id'],)).fetchall()
                return jsonify(hasVPN=bool(member['vpn_name']),user=member['email'] or member['vpn_name'],plans=plans,
                               canLink=bool(member['email'] and not member['telegram_id']))
            if op=='order':
                sku=data.get('sku')
                if not member or sku not in ITEMS or sku.startswith('tr'):
                    return fail()
                db.execute('INSERT INTO shop_plans(member,sku) VALUES(%s,%s)',(member['id'],sku))
                return jsonify(ok=True)
            if op in ('register','mail','approve','password','link'):
                with closing(sqlite3.connect(folder/'limits.db')) as limits:
                    limits.execute('CREATE TABLE IF NOT EXISTS limits(k TEXT PRIMARY KEY,count INTEGER,expires INTEGER)')
                    try:
                        portal.throttle(limits,'shop:'+request.remote_addr,24,300)
                        portal.throttle(limits,'shop:'+login.lower(),8,300)
                    except portal.Problem as e:
                        return fail(str(e))
                if op=='password':
                    user=existing(login)
                    password=data.get('password','')
                    actual=portal.password(password,user['salt'] if user else b'A2ID'+bytes(16))
                    if not user or password in ('','1111') or not hmac.compare_digest(actual,user['pw']):
                        return fail()
                    return finish(db,provision(db,user['name'])['id'],sid,user)
                db.execute('DELETE FROM shop_challenges WHERE browser=%s OR expires<=now()',(sign(browser),))
                browser=secrets.token_urlsafe(32)
                if op in ('register','mail'):
                    email=login.lower()
                    if not re.fullmatch(r'[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,63}',email):
                        return fail('Проверьте адрес почты.')
                    code=f'{secrets.randbelow(1000000):06}'
                    db.execute("""INSERT INTO shop_challenges(browser,kind,identity,proof,expires)
                        VALUES(%s,%s,%s,%s,now()+interval '5 minutes')""",
                        (sign(browser),op,email,sign(browser+code)))
                    deliver('email',email,code,None)
                    return cookie(dict(step='code'),BROWSER,browser,300)
                ticket=secrets.token_urlsafe(24)
                number=number_for(ticket)
                if op=='link':
                    if not member or not member['email'] or member['telegram_id']:
                        return fail()
                    identity,uid='link:'+str(member['id']),None
                else:
                    user=existing(login)
                    row=db.execute('SELECT id,telegram_id FROM shop_members WHERE email=%s',
                                   (login.lower(),)).fetchone()
                    if user and user['uid']:
                        identity,uid='vpn:'+user['name'],user['uid']
                    elif row:
                        identity,uid='store:'+str(row['id']),row['telegram_id']
                    else:
                        identity,uid='',None
                db.execute("""INSERT INTO shop_challenges(browser,kind,identity,proof,telegram_id,expires)
                    VALUES(%s,%s,%s,%s,%s,now()+interval '120 seconds')""",
                    (sign(browser),op,identity,sign(ticket),uid))
                if op=='link':
                    return cookie(dict(step='wait',number=number,
                        link=f'https://t.me/{bot_name}?start=shoplink_{ticket}'),BROWSER,browser,120)
                if uid:
                    deliver(op,uid,number,ticket)
                return cookie(dict(step='wait',number=number),BROWSER,browser,120)
            if op not in ('verify','poll','cancel') or not browser:
                return fail()
            row=db.execute("""SELECT * FROM shop_challenges WHERE browser=%s
                AND expires>now() FOR UPDATE""",(sign(browser),)).fetchone()
            if not row:
                return fail('Запрос истёк. Начните заново.')
            kind,identity=row['kind'],row['identity']
            if op=='poll' and kind in ('approve','link') and row['decision'] is None:
                return jsonify(step='wait')
            if op=='verify' and kind in ('register','mail'):
                if not hmac.compare_digest(row['proof'],sign(browser+data.get('code',''))) and row['attempts']<4:
                    db.execute('UPDATE shop_challenges SET attempts=attempts+1 WHERE browser=%s',(sign(browser),))
                    return fail('Проверьте код.')
            db.execute('DELETE FROM shop_challenges WHERE browser=%s',(sign(browser),))
            if op=='cancel':
                return cookie(dict(ok=True),BROWSER,'',0)
            if op=='verify' and kind in ('register','mail'):
                if not hmac.compare_digest(row['proof'],sign(browser+data.get('code',''))):
                    return fail()
                if kind=='register' and existing(identity):
                    return jsonify(error='У вас уже есть аккаунт. Войдите по паролю или через Telegram.',existing=True),409
                if kind=='register':
                    db.execute('INSERT INTO shop_members(email) VALUES(%s) ON CONFLICT(email) DO NOTHING',(identity,))
                found=db.execute('SELECT id FROM shop_members WHERE email=%s',(identity,)).fetchone()
                return finish(db,found['id'],sid) if found else fail()
            if op!='poll' or not row['decision']:
                return fail('Вход не подтверждён.')
            uid=row['telegram_id']
            if kind=='link':
                if not member or identity!='link:'+str(member['id']):
                    return fail()
                if not db.execute("""UPDATE shop_members SET telegram_id=%s WHERE id=%s AND telegram_id IS NULL
                    AND NOT EXISTS(SELECT 1 FROM shop_members WHERE telegram_id=%s)""",(uid,member['id'],uid)).rowcount:
                    return fail()
                return jsonify(ok=True)
            if identity.startswith('vpn:'):
                user=existing(identity[4:])
                if not user or user['uid']!=uid:
                    return fail()
                return finish(db,provision(db,user['name'])['id'],sid,user)
            else:
                found=db.execute('SELECT id FROM shop_members WHERE id=%s AND telegram_id=%s',
                                 (int(identity[6:]),uid)).fetchone()
            return finish(db,found['id'],sid) if found else fail()
    return app
