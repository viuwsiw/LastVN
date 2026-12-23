"""Run from portal with python3 -m store.lab.check <output-directory>."""
from pathlib import Path
import re
import sys
from playwright.sync_api import sync_playwright
from .build import render

out=Path(sys.argv[1])
html=render()
(out/'LastVN-shop.html').write_text(html)
with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path='/usr/bin/chromium', args=['--no-sandbox'])
    for width in [1390,390,320]:
        p=browser.new_page(viewport=dict(width=width,height=920 if width>500 else 844))
        p.set_default_timeout(3000)
        errors=[]
        p.on('pageerror',lambda error: errors.append(str(error)))
        p.route('http://localhost/shop',lambda r:r.fulfill(body=html,content_type='text/html'))
        p.goto('http://localhost/shop#cabinet')
        def shot(name):
            p.wait_for_timeout(480)
            assert p.evaluate('document.documentElement.scrollWidth<=innerWidth'),name
            if name in ('register','login'):
                box=p.locator('.authbox').bounding_box()
                assert abs(box['x']+box['width']/2-width/2)<2
                assert abs(box['y']+box['height']/2-p.viewport_size['height']/2)<30
            if width>320:
                p.screenshot(path=str(out/f'{name}{width}.png'),full_page=name=='subscriptions')
        def login():
            p.fill('#mailLabel input','example@example.org')
            p.click('#shopAuth button')
            code=re.search(r'\b[0-9]{6}\b',p.inner_text('#authHint'))[0]
            p.fill('#pinLabel input','123456' if code!='123456' else '654321')
            p.click('#shopAuth button')
            assert p.inner_text('#shopError')
            p.fill('#pinLabel input',code)
            p.click('#shopAuth button')
            p.wait_for_selector('#myPlans')
        shot('register')
        login()
        assert p.locator('.plan').count()==0
        p.click('#leave')
        p.click('#switchAuth')
        shot('login')
        login()
        p.click('#leave')
        p.click('#example')
        shot('subscriptions')
        p.click('#filters button:last-child')
        assert p.locator('.plan.ended').count()==1
        p.click('#filters button:first-child')
        p.click('.plan.ai .cardFoot a')
        p.fill('#details input[type=email]','demo@example.com')
        for field in ('register','consent','terms'):
            if p.is_visible('[name='+field+']'):p.check('[name='+field+']')
        p.click('#details .cta')
        p.wait_for_selector('#ready')
        p.keyboard.press('Escape')
        p.wait_for_selector('.wait')
        p.click('.activate')
        p.reload()
        p.wait_for_selector('.ai.plan.active')
        assert p.locator('.plan').count()==3
        assert 'продлено' in p.inner_text('.ai.plan.active')
        assert not errors, errors
        print(width,'OK')
        p.close()
