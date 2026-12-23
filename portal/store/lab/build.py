"""Standalone, offline storefront prototype. Not part of store.build or deployment."""
from pathlib import Path
import re
import sys
from store.build import build

HERE = Path(__file__).parent

def render():
    page = build().replace("const demo=location.origin!=='https://lastvn.ru'", "const demo=true")
    page = re.sub(r'  if\(!demo\)\{.*?\n  \}', '  shopOrder(sku)', page, flags=re.S)
    assert 'fetch(' not in page
    page = page.replace('https://lastvn.ru/#account','#cabinet')
    page = re.sub(r'<a href="https://lastvn.ru/">Главная.*?(?=<a class="spot")','',page)
    page = re.sub(r'(<nav id="quick"[^>]*>).*?(?=<a [^>]*href="#spotify")',r'\1',page,flags=re.S)
    page = page.replace('Подключить Spotify','Spotify').replace('Подключить ChatGPT','ChatGPT')
    page = page.replace('href="https://lastvn.ru/"','href="#plus"')
    page = page.replace('</head>','<style>'+ (HERE/'account.css').read_text()+'</style></head>')
    page = page.replace('<section id="spotify">',(HERE/'account.html').read_text()+'<section id="spotify">')
    page = page.replace("window.addEventListener('hashchange',current);current()", (HERE/'account.js').read_text())
    page = page.replace('Демо · заявка не отправлена','Тестовый заказ').replace('После запуска здесь появится одноразовая ссылка на Telegram-бота.','Оплата и отправка заявки отключены на стенде.')
    return page

if __name__=='__main__':
    Path(sys.argv[1]).write_text(render())
