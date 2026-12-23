"""Loopback-only store integration lab. No production delivery, tokens or VPN writes."""
from contextlib import closing
from pathlib import Path
import re
import sqlite3
from flask import Flask, request, jsonify, abort
from psycopg.rows import dict_row
import portal
from store import pg, ITEMS
from .build import HERE, render

ROOT = HERE.parents[1]
DENIED = 'Проверьте данные для входа.'


def create_app(folder, deliver, *, bot_name):
    if not re.fullmatch(r'[A-Za-z0-9_]{2,29}bot',bot_name,re.I):
        raise ValueError('Invalid bot name')
    folder = Path(folder).resolve()
    app = Flask(__name__)
    app.config.update(MAX_CONTENT_LENGTH=4096, TRUSTED_HOSTS=['127.0.0.1','localhost'])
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

    def subscription(user):
        with closing(sqlite3.connect(source,uri=True)) as catalog:
            plan=catalog.execute("""SELECT ends,used_gib,quota_gib,token FROM vpn_catalog
                WHERE name=? AND active=1 AND ends>unixepoch()""",(user['name'],)).fetchone()
        if not plan:
            return dict(error='Активной подписки нет.'),400
        return dict(ends=plan[0]*1000,used=plan[1],quota=plan[2],
                       url='https://example.invalid/sub/'+plan[3])

    def order(db,member,data):
        sku=data.get('sku')
        if not member or sku not in ITEMS or sku.startswith('tr'):
            return dict(error='Ошибка'),400
        db.execute('INSERT INTO shop_plans(member,sku) VALUES(%s,%s)',(member['id'],sku))
        return dict(ok=True)

    def throttle(login,ip):
        with closing(sqlite3.connect(folder/'limits.db')) as limits:
            limits.execute('CREATE TABLE IF NOT EXISTS limits(k TEXT PRIMARY KEY,count INTEGER,expires INTEGER)')
            portal.throttle(limits,'shop:'+ip,24,300)
            portal.throttle(limits,'shop:'+login.lower(),8,300)

    from ..member import create,unpack
    engine=create(portal,database,existing,deliver,bot_name,subscription,throttle,order)
    app.claim=engine.claim
    app.decide=engine.decide

    @app.post('/shop-api')
    def api():
        if request.headers.get('Origin')!=request.host_url.rstrip('/') or not request.is_json:
            abort(403)
        data=request.json
        cookies={'__Host-'+key:value for key,value in request.cookies.items()}
        body,status,header=unpack(engine.api(data,cookies,request.remote_addr))
        res=jsonify(body)
        if header:
            name,value,ttl=header
            res.set_cookie(name.removeprefix('__Host-'),value,httponly=True,samesite='Strict',
                           secure=request.is_secure,path='/shop-api',max_age=ttl)
        return res,status
    return app
