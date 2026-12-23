"""Run exclusively with the disposable PostgreSQL lab volume and synthetic identities."""
from pathlib import Path
from urllib.parse import urlparse, parse_qs
import os
import sqlite3
import secrets
from threading import Thread
from contextlib import closing
from werkzeug.serving import make_server
from playwright.sync_api import sync_playwright
import portal
from store import pg
from .server import create_app
from ..member_bot import prompt, callback, start_link


def exercise(folder,out):
    suffix=secrets.token_hex(4)
    login='fixture_'+suffix
    email=login+'@example.invalid'
    shop_email='buyer_'+suffix+'@example.invalid'
    password=secrets.token_urlsafe(24)
    tg_id=secrets.randbelow(100000000)+100
    sub_token=secrets.token_urlsafe(24)
    with closing(sqlite3.connect(folder/'fixture.db')) as db,db:
        db.executescript('''CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY,mail TEXT,salt BLOB,pw BLOB);
        CREATE TABLE IF NOT EXISTS telegram(name TEXT PRIMARY KEY,uid INTEGER UNIQUE);
        CREATE TABLE IF NOT EXISTS vpn_catalog(name TEXT PRIMARY KEY,active INTEGER,ends INTEGER,
            used_gib INTEGER,quota_gib INTEGER,token TEXT);
        CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY);''')
        db.execute('INSERT INTO users VALUES(?,?,?,?)',(login,email,*portal.new_password(password)))
        db.execute('INSERT INTO telegram VALUES(?,?)',(login,tg_id))
        db.execute('INSERT INTO vpn_catalog VALUES(?,1,unixepoch()+2592000,12,100,?)',(login,sub_token))
        snapshot=list(db.iterdump())
    messages=[]
    def mock(kind,target,number,ticket):
        messages.append((kind,target,number,prompt(number,ticket) if ticket else None))
    app=create_app(folder,mock,bot_name='LastVNFixtureBot')
    def decide(uid,yes=True):
        data=messages[-1][3]['reply_markup']['inline_keyboard'][0][0 if yes else 1]['callback_data']
        return callback(app.decide,dict(message=dict(chat=dict(id=uid,type='private')),data=data,**{'from':dict(id=uid)}))
    server=make_server('127.0.0.1',0,app,threaded=True)
    thread=Thread(target=server.serve_forever,daemon=True)
    thread.start()
    base='http://127.0.0.1:'+str(server.server_port)
    try:
        with pg.connect((folder/'shop.pg').read_text().strip(),folder/'socket') as sql,sync_playwright() as pw:
            def count():
                return sql.execute('SELECT count(*) FROM shop_members WHERE email=%s',(shop_email,)).fetchone()[0]
            b=pw.chromium.launch(executable_path='/usr/bin/chromium',args=['--no-sandbox'])
            p=b.new_page(viewport=dict(width=1390,height=920))
            p.set_default_timeout(6000)
            errors=[]
            p.on('pageerror',lambda e: errors.append(str(e)))
            p.route('**/*',lambda r:r.continue_() if r.request.url.startswith(base+'/') else r.abort())
            def shot(name):
                p.wait_for_timeout(520)
                p.screenshot(path=str(out/(name+'.png')))
            def api(op,origin=base,**fields):
                return p.request.post(base+'/shop-api',data=dict(op=op,**fields),headers={'Origin':origin})
            p.goto(base+'/')
            p.wait_for_selector('#plus')
            assert 'VPN' not in p.inner_text('body').upper()
            assert not p.locator('a[href*="/vpn"]').count()
            shot('store-home')
            p.click('#enter')
            p.wait_for_selector('#shopAuth')
            shot('store-register')
            def membership():
                return sql.execute("""SELECT count(email),count(vpn_name) FROM shop_members
                    WHERE email=%s OR vpn_name=%s""",(email,login)).fetchone()
            def denied():
                assert not p.locator('#vpnAccess').is_visible()
                assert api('vpnSubscription').status==403
                assert api('vpnSubscription',login=login).status==403
                assert sub_token not in p.content()
            def allowed():
                p.click('#vpnAccess')
                p.wait_for_selector('#vpnAddress')
                assert p.input_value('#vpnAddress')=='https://example.invalid/sub/'+sub_token
                assert '12 из 100' in p.inner_text('#vpnState')
                assert api('vpnSubscription',login='another').status==403
            denied()
            p.fill('#mailLabel input','  '+email.upper()+'  ')
            p.click('#shopAuth button')
            p.wait_for_selector('#pinLabel input')
            assert messages[-1][1]==email and membership()==(0,0)
            assert 'уже есть' not in p.inner_text('body')
            p.fill('#pinLabel input',messages[-1][2])
            p.click('#shopAuth button')
            p.locator('#shopError').filter(has_text='уже есть').wait_for()
            assert membership()==(0,0) and not api('me').json()['user']
            denied()
            assert p.is_visible('#secretLabel input') and p.is_visible('#viaTelegram')
            shot('store-existing')
            p.click('#switchAuth')
            p.click('#switchAuth')
            print('DUPLICATE_VPN_EMAIL_OTP_OK NO_SHADOW_ACCOUNT_OK')
            assert not count()
            p.fill('#mailLabel input',shop_email)
            p.click('#shopAuth button')
            p.wait_for_selector('#pinLabel input')
            code=messages[-1][2]
            assert code not in p.inner_text('body') and not count()
            assert api('verify',code='000000' if code!='000000' else '111111').status==400
            p.fill('#pinLabel input',code)
            p.click('#shopAuth button')
            p.wait_for_selector('#myPlans')
            assert count()==1 and api('verify',code=code).status==400
            assert api('me').json()['user']==shop_email and not api('me').json()['hasVPN']
            denied()
            assert api('me','https://invalid.example').status==403
            assert p.request.post(base+'/account/',data={'op':'me'}).json()=={'screen':'login'}
            assert p.request.post(base+'/account/',data={'op':'login'}).status==403
            assert api('order',sku='pk6').ok
            p.reload()
            p.wait_for_selector('.wait')
            assert sql.execute('SELECT count(*) FROM shop_plans p JOIN shop_members m ON p.member=m.id WHERE m.email=%s',(shop_email,)).fetchone()[0]==1
            p.click('#linkTG')
            p.locator('#linkStatus').filter(has_text='№').wait_for()
            url=urlparse(p.locator('#linkStatus a').get_attribute('href'))
            assert url.netloc=='t.me' and url.path=='/LastVNFixtureBot'
            msg={'text':'/start '+parse_qs(url.query)['start'][0],'from':{'id':tg_id+1},
                 'chat':{'type':'private','id':tg_id+1}}
            assert not start_link(app.claim,dict(msg,chat={'type':'group','id':tg_id+1}))
            assert start_link(app.claim,msg) and not start_link(app.claim,msg)
            assert messages[-1][2] in p.inner_text('#linkStatus')
            assert not decide(tg_id)
            assert decide(tg_id+1) and not decide(tg_id+1)
            p.locator('#linkStatus').filter(has_text='привязан').wait_for()
            print('SHOP_REGISTRATION_OTP_PG_OK ORDER_PG_OK SHOP_ONLY_OK')
            p.click('#leave')
            p.wait_for_selector('#identity')
            assert not api('me').json()['user']
            def begin(name):
                p.click('#viaTelegram')
                p.fill('#mailLabel input',name)
                p.click('#shopAuth button')
                p.locator('#authTitle').filter(has_text='Проверьте').wait_for()
                assert messages[-1][2] in p.inner_text('#authHint')
            begin(shop_email)
            assert messages[-1][1]==tg_id+1 and decide(tg_id+1)
            p.wait_for_selector('.wait')
            denied()
            print('BUYER_OTP_AND_TG_NO_VPN_OK')
            p.click('#leave')
            p.click('#viaPassword')
            p.fill('#mailLabel input',login)
            p.fill('#secretLabel input',password)
            p.click('#shopAuth button')
            p.wait_for_selector('#myPlans')
            assert api('me').json()==dict(user=login,plans=[],canLink=False,hasVPN=True)
            assert membership()==(0,1)
            p.reload()
            allowed()
            shot('store-vpn')
            p.context.grant_permissions(['clipboard-read','clipboard-write'],origin=base)
            p.click('#vpnCopy')
            p.locator('#vpnCopy').filter(has_text='Скопировано').wait_for()
            assert p.evaluate('navigator.clipboard.readText()')==p.input_value('#vpnAddress')
            p.click('#vpnAccess')
            assert not p.input_value('#vpnAddress')
            p.click('#leave')
            p.wait_for_selector('#identity')
            denied()
            begin(login)
            shot('store-telegram')
            assert messages[-1][1]==tg_id and not decide(tg_id+1)
            assert b.new_page().request.post(base+'/shop-api',data={'op':'poll'},headers={'Origin':base}).status==400
            assert decide(tg_id,False)
            p.locator('#shopError').filter(has_text='подтверждён').wait_for()
            begin(email)
            assert decide(tg_id) and not decide(tg_id)
            p.wait_for_selector('#myPlans')
            assert api('me').json()['user']==login
            assert sql.execute('SELECT count(*) FROM shop_members WHERE vpn_name=%s',(login,)).fetchone()[0]==1
            assert api('poll').status==400 and membership()==(0,1)
            allowed()
            p.set_viewport_size(dict(width=390,height=844))
            shot('store-vpn-mobile')
            assert p.evaluate('document.documentElement.scrollWidth <= innerWidth')
            p.click('#leave')
            p.wait_for_selector('#identity')
            denied()
            assert not p.input_value('#vpnAddress')
            print('VPN_PASSWORD_RELOAD_TG_ACCESS_OK LOGOUT_REVOKED_OK')
            p.goto(base+'/vpn')
            assert 'VPN' in p.title()
            assert not errors,errors
            with closing(sqlite3.connect(folder/'fixture.db')) as db:
                assert list(db.iterdump())==snapshot
            print('EXISTING_PASSWORD_OK TELEGRAM_SHOP_AND_EXISTING_OK DENY_REPLAY_OK VPN_UNCHANGED ROOT_SHOP_VPN_PATH_OK')
            b.close()
    finally:
        server.shutdown()
        thread.join()
        server.server_close()


if __name__=='__main__':
    exercise(Path(os.environ['LAB_DIR']),Path(os.environ['LAB_OUT']))
