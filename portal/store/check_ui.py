from playwright.sync_api import sync_playwright
from .build import build
from pathlib import Path
import sys
out=Path(sys.argv[1])
with sync_playwright() as pw:
 b=pw.chromium.launch(executable_path='/usr/bin/chromium',args=['--no-sandbox'])
 for w in [390,1440,320]:
  p=b.new_page(viewport=dict(width=w,height=844 if w<500 else 940))
  p.on('pageerror',lambda e: print(e))
  p.set_default_timeout(2000)
  p.set_content(build())
  p.evaluate('document.fonts.ready')
  for link,tab,n in [('ai','plus',2),('apple','gift',4),('spot','spotify',6)]:
   p.click(('#quick' if w<500 else '#menu')+' .'+link)
   for i in range(n):
    if i==3 and tab=='spotify':p.click('.regions button:last-child')
    p.locator('#'+tab+' .variants button').nth(i%3 if tab=='spotify' else i).click()
    p.wait_for_selector('#checkoutForm')
    if tab=='spotify':p.select_option('#kind select','new' if i%2 else 'existing')
    if w!=320 and i==(1 if tab=='spotify' else 0):
     p.wait_for_timeout(340)
     p.screenshot(path=str(out/f'{tab}-{w}.png'))
    assert p.evaluate("!document.querySelector('#details').checkValidity()")
    p.fill('#details input[type=email]','demo@example.org')
    if p.is_visible('#registration'):p.check('[name=register]')
    p.check('[name=consent]')
    assert p.evaluate("!document.querySelector('#details').checkValidity()")
    p.check('[name=terms]')
    p.click('#details .cta')
    p.wait_for_selector('#ready')
    p.keyboard.press('Escape')
  print(w,'ok')
