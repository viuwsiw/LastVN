"""Build the real checkout with the account cabinet. No demo order handler."""
from .lab.build import render,HERE
from .build import build


def storefront():
    page=render(connected=True)
    checkout=build()
    start='const demo='
    end='window.addEventListener(\'hashchange\',current);current()'
    live=checkout[checkout.index(start):checkout.index(end)]
    live=live.replace("const demo=location.origin!=='https://lastvn.ru'",'const demo=false')
    page=page[:page.index(start)]+live+page[page.index(';const shopOrder='):]
    page=page[:page.index(' return async sku=>')]+page[page.index('})()',page.index(' return async sku=>')):]
    page=page.replace(';const shopOrder=',';').replace("  const res=await fetch('/shop-api',",
        "  const body=await payload(op,args)\n  const res=await fetch('/account/',").replace(
        'JSON.stringify({op,...args})','JSON.stringify(body)')
    seal=(HERE.parents[1]/'auth_box.js').read_text().replace("api({op:'auth_key'})","api('auth_key')")
    page=page.replace(' async function api(op,args={}){',seal+'\n'+(HERE.parent/'member_ui.js').read_text()+'\n async function api(op,args={}){')
    page=page.replace('<p id="shopError"',"""<label id="shopConsent" style="display:block;font-size:13px"><input style="width:auto;height:auto" type="checkbox" required id="shopPolicy"> Я ознакомился с <a style="text-decoration:underline" href="/policy" target="_blank" rel="noopener">политикой обработки данных</a></label><p id="shopError" """)
    page=page.replace("  mail.type=credentials?", "  $('#shopConsent').hidden=verify||waiting\n  mail.type=credentials?")
    page=page.replace('Создать тестовый заказ','Продолжить в Telegram').replace('Тестовая ссылка','Ссылка')
    page=page.replace('<div class="testnote">Стенд · Тестовое окружение. Платежи отключены.</div>','')
    page=page.replace("'Активна до '+date(plan.ends)+' · '+plan.used+' из '+plan.quota+' ГиБ'",
        "(plan.ends?'Активна до '+date(plan.ends):'Активна')+' · '+plan.used+' ГиБ'+(plan.quota?' из '+plan.quota+' ГиБ':'')")
    for marker in ('/shop-api','example.invalid','Тестовое окружение','shopOrder(','Создать тестовый'):
        if marker in page: raise ValueError(marker)
    for marker in ('store_sealed','store_member','id="shopPolicy"', 'shop_order','vpnAccess'):
        if marker not in page: raise ValueError(marker)
    return page
