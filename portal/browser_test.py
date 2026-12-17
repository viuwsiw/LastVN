"""Offline Playwright tests. All external traffic intercepted. Fake SMTP."""
import http.client
import json
from pathlib import Path
import socket
import tempfile
import threading
from playwright.sync_api import sync_playwright
import portal as a
import login_fix


def main(tmp):
    a.HOST='https://lastvn.ru'
    a.DATA=Path(tmp)
    a.SNAP=a.DATA/'snapshot'
    token='b'*32
    a.SNAP.write_text(json.dumps({'demo':dict(token=token,active=True,used=14312321344,uploaded=1431321344,quota=0,rate=0)}))
    codes=[]
    questions=[]
    a.send_question=lambda *args:questions.append(args)
    a.send=lambda mail,purpose,code:codes.append(code)
    a.health.snapshot=lambda: {'ru':True,'de':True,'mail':True}
    a.init()
    a.tg.token='test'
    a.tg.username='example_bot'
    a.tg.OWNER=a.DATA/'owner'
    a.tg.OWNER.write_text('123')
    a.monitor.STATS=a.DATA/'metrics'
    sock=tmp+'/server'
    srv=a.Server(sock,a.Handler)
    threading.Thread(target=srv.serve_forever,daemon=True).start()
    env={'__name__':'fixture'}
    installed = login_fix.install.patch(Path('../lastos-subscriptions.py').read_text())
    legacy = installed.replace('data-ui="glass-subscription"', 'data-ui="legacy"')
    exec(login_fix.web_subscription(legacy),env)
    env.update(CENTRAL_DE=True,DE_ONLY=True,NAME='LastVN: Германия 🇩🇪')
    failures=[]
    def route(r):
        if r.request.url==a.HOST+'/account/':
            a.SNAP.touch()  # Simulate the periodic LastVN data service heartbeat.
            packet=json.loads(r.request.post_data_buffer)
            assert packet['op'] not in a.auth_box.OPS
            assert b'test-password' not in r.request.post_data_buffer
            if packet['op']=='sealed' and failures:
                fault=failures.pop()
                if fault=='network':r.abort()
                else:r.fulfill(status=fault,content_type='text/html',body='debug output')
                return
            if packet['op']=='sealed':
                assert set(packet)=={'op','jwe'} and len(packet['jwe'].split('.'))==5
            c=http.client.HTTPConnection('localhost')
            c.sock=socket.socket(socket.AF_UNIX)
            c.sock.connect(sock)
            c.request('POST','/account/',r.request.post_data_buffer,headers={'X-Real-IP':'92.243.74.67',**{k:v for k,v in r.request.all_headers().items() if k in ('cookie','origin','content-type','user-agent')}})
            response=c.getresponse()
            headers=dict(response.getheaders())
            if response.headers.get_all('Set-Cookie'):
                headers['Set-Cookie']='\n'.join(response.headers.get_all('Set-Cookie'))
            r.fulfill(status=response.status,headers=headers,body=response.read())
            c.close()
        elif r.request.url==a.SUB+token:
            r.fulfill(content_type='text/html; charset=utf-8',headers={'Content-Security-Policy':login_fix.subscription_csp()},body=env['_lv_web_card']('demo',14312321344,0,0,'/sub/'+token,uploaded=1431321344))
        elif r.request.url==a.HOST+'/':
            r.fulfill(content_type='text/html; charset=utf-8',body=Path('index.html').read_text())
        else:
            r.abort()
    with sync_playwright() as pw:
        browser=pw.chromium.launch(executable_path='/usr/bin/chromium',args=['--no-sandbox'])
        p=browser.new_page(viewport=dict(width=1280,height=850),reduced_motion='reduce')
        p.set_default_timeout(10000)
        p.route('**/*',route)
        errors=[];p.on('pageerror',lambda e:errors.append(str(e)))
        def submit(**fields):
            for name,val in fields.items():
                p.locator('[name='+name+']').fill(val)
            p.locator('#panel button[type=submit]').click()
        def go(dest):
            p.locator('[data-go='+dest+']').click()
        def resend(message='Код отправлен на почту'):
            button=p.locator('[data-go=resend]')
            assert p.locator('#panel [role=status]').inner_text()==message
            assert button.is_disabled()
            count=len(codes)
            # Advance the client cooldown and expire only the fixture's rate limits.
            with a.connect() as db:
                db.execute('DELETE FROM limits')
            p.evaluate('()=>{const before=Date.now; Date.now=()=>before()+61000}')
            button.click()
            button.filter(has_text="·").wait_for()
            p.get_by_text(message,exact=True).wait_for()
            assert button.is_disabled() and len(codes)==count+1
        def screen(name):
            p.wait_for_timeout(200)
            p.screenshot(path=str(Path.cwd()/(name+'.png')))
        p.add_init_script('HTMLCanvasElement.prototype.getContext=()=>null')
        p.goto(a.HOST)
        p.locator('#ru.up').wait_for()
        assert p.locator('.support').get_attribute('href')=='https://t.me/iuanvl'
        p.locator('#auth.up').wait_for()
        assert p.locator('#auth b').bounding_box()['height']>8
        assert p.locator('#auth b').inner_text()=='Доступен'
        assert p.locator('.pause').is_hidden()
        p.locator('.nodes').click()
        assert '465' not in p.locator('#checks').inner_text()
        assert 'Почт' not in p.locator('#checks').inner_text()
        a.health.snapshot=lambda: {"ru":None,"de":True,"mail":False}
        p.evaluate("window.dispatchEvent(new Event('online'))")
        p.locator("#ru b").filter(has_text="Устарело").wait_for(state="attached")
        assert p.locator("#de.down,#ru.down").count()==0
        a.health.snapshot=lambda: {"ru":True,"de":True,"mail":False}
        p.locator("#ru.up").wait_for(state="attached",timeout=7000)
        # A busy mail worker and a failed SMTP probe must not hide node status.
        a.health.snapshot=lambda: {'ru':True,'de':True,'mail':False}
        with a.MAIL_SLOT:
            p.evaluate("""() => new Promise(resolve => {
                const observer=new MutationObserver(()=>{observer.disconnect();resolve(true)});
                observer.observe(document.querySelector('#report'),{childList:true});
                window.dispatchEvent(new Event('online'));
            })""")
            assert p.locator('#mailState,#mailMessage').count()==0
            assert p.locator('#auth.up').count()==1
            assert p.locator('#de.up,#ru.up').count()==2
        a.health.snapshot=lambda: {'ru':True,'de':True,'mail':True}
        p.evaluate("""() => new Promise(resolve => {
                const observer=new MutationObserver(()=>{observer.disconnect();resolve(true)});
                observer.observe(document.querySelector('#report'),{childList:true});
                window.dispatchEvent(new Event('online'));
            })""")
        assert p.locator('#report div').count()==3
        p.locator('.nodes').click()
        screen('status')
        p.set_viewport_size(dict(width=375,height=800))
        assert p.evaluate('document.documentElement.scrollWidth <= innerWidth')
        screen('status-mobile')
        p.locator('#toggle').click()
        p.locator('#menu a[href="#setup"]').click()
        p.locator('.guide button').nth(1).click()
        assert 'INCY' in p.locator('.download').inner_text()
        p.locator('.guide').screenshot(path='guide.png')
        assert p.locator('footer a[href="https://t.me/last_vn"]').count()==1
        p.locator('footer').scroll_into_view_if_needed()
        p.wait_for_timeout(600)
        p.locator('footer').screenshot(path='footer.png')
        p.evaluate('window.scrollTo({top:0,behavior:"instant"})')
        p.set_viewport_size(dict(width=1280,height=850))
        p.locator('#menu a[href="#questions"]').click()
        p.locator('#ask').wait_for()
        assert p.locator('#mailState').count()==0
        screen('questions')
        p.set_viewport_size(dict(width=375,height=800))
        assert p.evaluate('document.documentElement.scrollWidth <= innerWidth')
        p.locator('#ask').scroll_into_view_if_needed()
        p.wait_for_timeout(350)
        assert p.locator('#ask button').is_visible()
        p.screenshot(path='questions-mobile.png',full_page=True)
        p.set_viewport_size(dict(width=1280,height=850))
        p.locator('[name=reply]').fill('reply@example.org')
        p.locator('[name=question]').fill('Как подключиться?')
        p.locator('#ask button').click()
        p.get_by_text('Вопрос отправлен.',exact=False).wait_for()
        assert len(questions)==1
        p.locator('#questionsPage .back').click()
        p.locator('.cta').click()
        screen('register')
        assert not p.locator('#panel input').count()
        with a.connect() as db:
            db.execute("INSERT INTO users VALUES('demo2',?,?,'demo@example.org',NULL)",a.new_password('test-password'))
        go('login')
        p.locator('.reveal').click()
        assert p.locator('[name=password]').get_attribute('type')=='text'
        p.locator('.reveal').click()
        go('reset')
        submit(login='demo@example.org')
        p.locator('[name=code]').wait_for()
        p.locator('[name=next]').fill('new-password')
        resend('Если почта привязана к аккаунту, на неё придёт код.')
        assert p.locator('[name=next]').input_value()=='new-password'
        submit(code=codes[-1],repeat='new-password')
        p.locator("[name=login]").wait_for()
        for fault in [403,200,'network']:
            failures.append(fault)
            submit(login='demo',password='1111')
            p.get_by_text('Сервис авторизации не отвечает',exact=True).wait_for()
            p.locator('#panel button[type=submit]:enabled').wait_for()
            assert not failures
        submit(login='demo',password='1111')
        submit(link=a.SUB+token,next='test-password',repeat='test-password')
        go('bind')
        submit(email='abc@example.org',password='test-password')
        p.locator('[name=code]').wait_for()
        resend()
        submit(code=codes[-1])
        p.locator('#sub').wait_for()
        session = next(c for c in p.context.cookies() if c['name']==a.COOKIE)
        assert session['secure'] and session['httpOnly'] and session['sameSite']=='Lax'
        assert session['path']=='/' and not session['domain'].startswith('.')
        assert not p.evaluate("document.cookie.includes('__Host-lastvn')")
        p.evaluate("()=>{const el=document.createElement('script'); el.textContent='window.testCSP=1';document.head.append(el)}")
        assert not p.evaluate('window.testCSP')
        screen('dashboard')
        p.set_viewport_size(dict(width=390,height=844))
        screen('phone')
        p.locator('#sub').click()
        p.get_by_text('Моя подписка',exact=True).wait_for()
        assert p.locator('#incy').get_attribute('href')=='incy://add/'+a.SUB+token
        screen('subscription-mobile')
        assert p.evaluate('document.documentElement.scrollWidth <= innerWidth')
        p.locator('#showQR').click()
        p.locator('#qr svg').wait_for()
        assert p.locator('#qr').evaluate('el=>el.scrollWidth <= el.clientWidth')
        screen('qrcode')
        p.keyboard.press('Escape')
        p.locator('.profiles button').first.click()
        assert p.locator('.profiles li p').first.is_visible()
        p.locator('.guide button').nth(2).click()
        assert 'INCY' in p.locator('.download').inner_text()
        p.locator('.profiles button').first.click()
        p.evaluate('window.scrollTo(0,0)')
        p.set_viewport_size(dict(width=1280,height=920))
        screen('subscription')
        p.goto(a.HOST+'/#account')
        p.locator('#sub').wait_for()
        go('logout')
        p.wait_for_url('**/#top')
        p.locator('#enter').click()
        submit(login='ABC@example.org',password='test-password')
        p.locator('#sub').wait_for()
        p.once('dialog',lambda dialog:dialog.accept())
        go('logout_all')
        p.wait_for_url('**/#top')
        assert not any(c['name']==a.COOKIE for c in p.context.cookies())
        p.locator('#enter').click()
        submit(login='demo',password='test-password')
        p.locator('#sub').wait_for()
        with a.connect() as db:
            a.revoke_sessions(db,'demo')
        p.evaluate("window.dispatchEvent(new Event('pageshow'))")
        p.get_by_text('Сеанс завершён. Войдите заново.',exact=True).wait_for()
        assert p.locator('#sub').count()==0
        p.goto(a.HOST+'/#top')
        a.SNAP.write_text(a.SNAP.read_text().replace('demo','mama_test'))
        p.locator('#enter').click()
        submit(login='mama_test',password='1111')
        submit(link=a.SUB+token,next='test-password',repeat='test-password')
        go('tgbind')
        with a.connect() as db:
            code=a.tg.issue(a,db,123)
        submit(password='test-password',code=code)
        a.monitor.STATS.write_text(json.dumps(dict(stamp=int(a.time.time()),rx=851,tx=720,link=25000,pool=24000,active=1,connections=14,connected=1,cpu=27,ram=48)))
        go('admin')
        p.locator('#monitor meter').first.wait_for()
        p.locator('.web-stats tbody tr').first.wait_for()
        assert p.locator('.web-stats tbody tr').count()==7
        go('visits')
        p.get_by_text('Включить приём данных',exact=True).click()
        p.get_by_text('Отключить приём данных',exact=True).wait_for()
        p.goto(a.HOST+'/#top')
        p.locator('#netRefresh').click()
        p.locator('#sendConnection').wait_for()
        assert p.locator('#netIp').inner_text()=='92.243.74.67'
        p.locator('#sendConnection').click()
        p.get_by_text('Данные отправлены администратору.',exact=True).wait_for()
        p.goto(a.HOST+'/#account')
        go('admin')
        go('visits')
        p.locator('#visits summary').click()
        assert '92.243.74.67' in p.locator('#visits').inner_text()
        go('admin')
        p.locator('.web-stats').wait_for()
        screen('admin')
        p.set_viewport_size(dict(width=390,height=844))
        assert p.evaluate('document.documentElement.scrollWidth <= innerWidth')
        screen('admin-mobile')
        go('profile')
        go('logout')
        p.wait_for_url('**/#top')
        p.locator('.cta').click()
        p.get_by_text('Регистрация по приглашению',exact=True).wait_for()
        assert not p.locator('#panel input').count()
        assert not errors, errors
        browser.close()
    srv.shutdown()


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as t:
        main(t)
