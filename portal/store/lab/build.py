"""Standalone, offline storefront prototype. Not part of store.build or deployment."""
from pathlib import Path
import re
import sys
from store.build import build

HERE = Path(__file__).parent

def render(connected=False):
    page = build().replace("const demo=location.origin!=='https://lastvn.ru'", "const demo=true")
    page = re.sub(r'  if\(!demo\)\{.*?\n  \}', '  await shopOrder(sku)', page, flags=re.S)
    assert 'fetch(' not in page
    page = page.replace('https://lastvn.ru/#account','#cabinet')
    page = re.sub(r'<a href="https://lastvn.ru/">Главная.*?(?=<a class="spot")','',page)
    page = re.sub(r'(<nav id="quick"[^>]*>).*?(?=<a [^>]*href="#spotify")',r'\1',page,flags=re.S)
    page = page.replace('Подключить Spotify','Spotify').replace('Подключить ChatGPT','ChatGPT')
    page = page.replace('href="https://lastvn.ru/"','href="#plus"')
    page = page.replace('</head>','<style>'+ (HERE/'account.css').read_text()+'</style></head>')
    page = page.replace('<section id="spotify">',(HERE/'account.html').read_text()+'<section id="spotify">')
    script = (HERE/('connected.js' if connected else 'account.js')).read_text()
    script = script.replace('@CARDS',(HERE/'cards.js').read_text())
    page = page.replace("window.addEventListener('hashchange',current);current()",script)
    if connected:
        page = page.replace('<button id="example">Посмотреть пример кабинета →</button>',(HERE/'methods.html').read_text())
        page = page.replace('<label id="pinLabel"', '<label hidden id="secretLabel">Пароль<input type="password" maxlength="128" autocomplete="current-password"></label><label id="pinLabel"')
        page = page.replace('<div id="filters"', (HERE/'vpn.html').read_text()+'<div id="filters"')
        page = page.replace('<div id="filters"', '<button class="pill" id="linkTG">Привязать Telegram</button><p role="status" id="linkStatus"></p><div id="filters"')
        page = page.replace('Данные хранятся в этой вкладке. Письма и платежи отключены.', 'Тестовое окружение. Платежи отключены.')
        page = page.replace('Продолжить в Telegram','Создать тестовый заказ')
    page = page.replace('Демо · заявка не отправлена','Тестовый заказ').replace('После запуска здесь появится одноразовая ссылка на Telegram-бота.','Оплата и отправка заявки отключены на стенде.')
    return page

if __name__=='__main__':
    Path(sys.argv[1]).write_text(render())
