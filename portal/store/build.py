from . import ROOT, VERSION, ITEMS, records
import re, json

def build():
    s=(ROOT/'base.html').read_text()
    s=re.sub('<dialog .*?</dialog>','',s,flags=re.S)
    s=re.sub('<a href="https://t.me/lastgreen_support">.*?</a>','<a href="/policy" target="_blank" rel="noopener">Политика обработки данных</a>',s)
    s=re.sub('(<summary>Как (?:оформить заказ|получить код|подключить Spotify Premium)\\?</summary>)<p>.*?</p>',r'\1<p>Выберите услугу, укажите почту и ознакомьтесь с документами. Откройте Telegram по ссылке заказа и нажмите «Старт». Для карт App Store бот пришлёт реквизиты. Для подписок согласуйте оплату с администратором в чате заказа. Вернуться к заказам можно командой /orders.</p>',s)
    s=s.replace('Для заявки достаточно названия услуги.', 'В заявке укажите электронную почту. Для нового аккаунта подтвердите регистрацию.').replace('Настроим аккаунт и привяжем номер телефона','1 месяц · Настроим аккаунт и привяжем номер телефона').replace('Продлим Plus на вашем действующем аккаунте','1 месяц · Продлим Plus на действующем аккаунте')
    s=s.replace('<script>\nconst $=s=>',(ROOT/'form.html').read_text()+'<script>\nconst $=s=>')
    s=re.sub(r",(dlg|checkout|modal)=\$\('[^']+'\)",'',s)
    s=re.sub(r"^ *(?:\$\('#(?:term|total|send|denom|cost|request|service|sum|description|plusSend|close|dismiss|plusClose|buy|order|plusBuy)'\)|(?:dlg|checkout|modal)\.onclick|const item=button===offers).*?\n",'',s,flags=re.M)
    for label in records.LABELS.values():
        assert label in re.sub('<[^>]*>', '', s), 'Consent label changed'
    config=dict(version=VERSION,items=ITEMS,**records.TEXTS)
    js=(ROOT/'form.js').read_text().replace('@CONFIG',json.dumps(config,ensure_ascii=False).replace('<',r'\u003c'))
    s=s.replace("window.addEventListener('hashchange',current);current()",js+"\nwindow.addEventListener('hashchange',current);current()")
    assert 'lastgreen_support' not in s and 'id="checkoutForm"' in s
    return s

if __name__=='__main__':
    (ROOT/'shop.html').write_text(build())
    print(VERSION)
