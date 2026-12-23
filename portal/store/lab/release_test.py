"""Run in a separate process with only the lab volume. No outbound traffic."""
from http.server import HTTPServer
from http.client import HTTPConnection
from pathlib import Path
from contextlib import closing
from threading import Thread
from tempfile import TemporaryDirectory
import re, secrets, os
import portal as a
import store
from store import member_patch,storefront
from store.member_build import storefront as build
from playwright.sync_api import sync_playwright


def exercise(folder,tmp):
    assert (folder/'fixture.db').exists()
    os.environ.update(CREDENTIALS_DIRECTORY=str(folder),LASTVN_SHOP_SOCKET=str(folder/'socket'),
                      LASTVN_SHOP_VERSION=store.VERSION)
    for module,patch in [(store,member_patch.orders),(a.tg,member_patch.telegram),(a,member_patch.portal)]:
        path=Path(module.__file__)
        exec(compile(patch(path.read_text()),str(path),'exec'),vars(module))
    a.DATA=tmp
    a.init()
    inbox=[]
    telegram=[]
    a.delivery.config=lambda:dict(mail='test@example.invalid')
    a.delivery.deliver=lambda msg,*_: inbox.append(msg.get_content())
    a.tg.username='LabStoreBot'
    a.tg.owner=lambda: 1234
    a.tg.call=lambda token,method,**kwargs:telegram.append(kwargs)
    name='shop'+secrets.token_hex(5)
    email=name+'@example.invalid'
    password=secrets.token_urlsafe(24)
    token=secrets.token_hex(16)
    a.catalog=lambda:{name:dict(active=True,token=token,used=1024,quota=0)}
    with closing(a.connect()) as db,db:
        db.execute('INSERT INTO users VALUES(?,?,?,?,?)',(name,*a.new_password(password),email,a.digest(token)))
        db.execute('INSERT INTO telegram VALUES(?,?)',(name,67890))
    server=HTTPServer(('127.0.0.1',0),a.Handler)
    Thread(target=server.serve_forever,daemon=True).start()
    page=build()
    def forward(route):
        r=route.request
        if r.url=='https://lastvn.ru/':
            return route.fulfill(content_type='text/html; charset=utf-8',body=page)
        if r.url!='https://lastvn.ru/account/':return route.abort()
        con=HTTPConnection('127.0.0.1',server.server_port,timeout=10)
        con.request('POST','/account/',r.post_data.encode(),{'Content-Type':'application/json',
            'Origin':'https://lastvn.ru','Cookie':r.all_headers().get('cookie','')})
        res=con.getresponse()
        headers={'content-type':'application/json'}
        if res.getheader('Set-Cookie'):headers['set-cookie']=res.getheader('Set-Cookie')
        route.fulfill(status=res.status,headers=headers,body=res.read())
        con.close()
    with sync_playwright() as pw:
        browser=pw.chromium.launch(executable_path='/usr/bin/chromium',args=['--no-sandbox'])
        p=browser.new_page()
        p.set_default_timeout(7000)
        p.route('**/*',forward)
        p.on('pageerror',lambda e: print(str(e)[:100]))
        p.goto('https://lastvn.ru/')
        p.click('#enter')
        p.fill('#mailLabel input','buyer'+email)
        p.check('#shopPolicy')
        p.click('#shopAuth button')
        p.wait_for_selector('#pinLabel input')
        p.fill('#pinLabel input',re.search(r'\d{6}',inbox[-1])[0])
        p.click('#shopAuth button')
        p.wait_for_selector('#myPlans')
        assert not p.is_visible('#vpnAccess')
        def post(data):
            return p.evaluate("""async data=>{const r=await fetch('/account/',{method:'POST',
             headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});return [r.status,await r.json()]}""",data)
        assert post(dict(op='store_member',action='vpnSubscription'))[0]==403
        assert post(dict(op='store_member',action='password'))[0]==400
        status,result=post(dict(op='shop_order',account='existing',sku='pk6',email=email,terms=store.VERSION,
                                consent=store.VERSION,register='no'))
        assert status==200,result
        with storefront.database() as db:
            db.execute("UPDATE shop_orders SET state='done' WHERE id=%s",(result['order'],))
        assert post(dict(op='store_member',action='me'))[1]['plans'][0]['end']
        print('RELEASE_JWE_EMAIL_PG_ORDER_OK')
        p.click('#leave')
        p.click('#viaPassword')
        p.fill('#mailLabel input',name)
        p.fill('#secretLabel input',password)
        p.check('#shopPolicy')
        p.click('#shopAuth button')
        p.click('#vpnAccess')
        p.wait_for_selector('#vpnAddress')
        assert p.input_value('#vpnAddress')==a.SUB+token
        a.catalog=lambda:{name:dict(active=True,token='rotated')}
        assert post(dict(op='store_member',action='vpnSubscription'))[0]==400
        print('RELEASE_PASSWORD_BINDING_OK')
        p.click('#leave')
        p.click('#viaTelegram')
        p.fill('#mailLabel input',name)
        p.check('#shopPolicy')
        p.click('#shopAuth button')
        p.locator('#authTitle').filter(has_text='Проверьте').wait_for()
        data=telegram[-1]['reply_markup']['inline_keyboard'][0][0]['callback_data']
        with closing(a.connect()) as db:
            a.tg.handle(a,db,{'callback_query':{'id':'one','data':data,'from':{'id':67890},
                'message':{'chat':{'id':67890,'type':'private'}}}})
        p.wait_for_selector('#vpnAccess')
        print('RELEASE_TELEGRAM_OK')
        browser.close()
    server.shutdown()
    server.server_close()


if __name__=='__main__':
    with TemporaryDirectory() as tmp:
        exercise(Path(os.environ['LAB_DIR']),Path(tmp))
