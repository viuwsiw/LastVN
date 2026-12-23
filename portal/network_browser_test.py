"""Offline smoke test on the actual portal build. All requests intercepted."""
import asyncio
from pathlib import Path
from playwright.async_api import async_playwright


async def run():
    reports, errors = [], []
    async def route(r):
        req = r.request
        if req.url == 'https://lastvn.ru/':
            return await r.fulfill(content_type='text/html',body=Path('index.html').read_text())
        if req.url.endswith('/account/'):
            form=req.post_data_json
            op=form['op']
            if op=='net_share':
                assert form['consent']=='yes' and float(form['upDelay']) > 0
                reports.append(form)
            result={'me':dict(login='fixture',admin=True,remaining=900,screen='profile'),
                    'net_start':{'grant':'a'*32}, 'net_share':{'saved':True},
                    'net_history':{'reports':[]},'net_admin':dict(tcp=[],networks=[],reports=[])}
            return await r.fulfill(json=result.get(op,{}))
        if req.url.endswith('/network-test/'):
            mode=req.headers['x-measure']
            assert req.headers['x-grant']=='a'*32
            assert len(req.post_data_buffer or b'')==(262144 if mode=='up' else 0)
            await asyncio.sleep(.02 if mode=='ping' else .115)
            return await r.fulfill(content_type='application/octet-stream',
                                   body=bytes(1048576) if mode=='down' else b'OK')
        await r.abort()

    async with async_playwright() as pw:
        browser=await pw.chromium.launch(executable_path='/usr/bin/chromium')
        page=await browser.new_page(viewport=dict(width=390,height=844),reduced_motion='reduce')
        page.set_default_timeout(25000)
        page.on('pageerror',lambda e: (errors.append(str(e)),print(e)))
        await page.route('**/*',route)
        await page.goto('https://lastvn.ru/#account')
        await page.locator('[data-go=network]').click()
        await page.get_by_text('Начать проверку',exact=True).click()
        await page.get_by_text('Остановить',exact=True).click()
        await page.get_by_text('Проверить ещё раз',exact=True).click()
        share=page.get_by_text('Передать отчёт поддержке',exact=True)
        await share.wait_for()
        assert not reports
        assert await page.evaluate('document.documentElement.scrollWidth <= innerWidth')
        await share.click()
        await page.get_by_text('Отчёт передан',exact=True).wait_for()
        await page.locator('#panel [data-go=profile]').click()
        await page.locator('[data-go=admin]').click()
        await page.locator('[data-go=netAdmin]').click()
        await page.get_by_text('Сети по отчётам',exact=True).wait_for()
        assert len(reports)==1 and not errors,errors
        await browser.close()
        print('NETWORK_BROWSER_OK')

if __name__=='__main__':
    asyncio.run(run())
