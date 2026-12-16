from pathlib import Path
import sys
import re
import base64, hashlib
root=Path(__file__).parent
control = __name__=='__main__' and sys.argv[1:]==['--control']
read=lambda name:(root/name).read_text()
s=read('base.html').replace('<!--connection-->',read('connection.html'))
s=re.sub(r'</nav>.*?</header>','</nav><button type="button" id="toggle" aria-expanded="false" aria-controls="menu">Меню</button><a id="enter" class="glass pill" href="#account">Личный кабинет</a></header><div id="landing">',s)
s=s.replace('href="https://t.me/iuanvl">Получить доступ','href="#register">Получить доступ')
s=s.replace('Напишите @iuanvl в Telegram и укажите своё устройство. Я помогу выбрать приложение и добавить персональную ссылку на подписку.', 'Создайте аккаунт и подтвердите почту или Telegram. Для подключения напишите @iuanvl в Telegram. Если у вас уже есть подписка, войдите в личный кабинет.')
s=s.replace('<!--guide-->',read('guide.html'))
faq=s[s.index('<section id="faq">'):s.index('<footer>')]
sections=read('sections.html').replace('<!--FAQ-->',faq.replace('<h2>Вопросы</h2>',''))
s=s.replace(faq,'</div>'+sections).replace('href="#faq"','href="#questions"')
shared=read('public_ui.js')
ui=read('ui.js').replace('/*PUBLIC_UI*/',shared)
crypto_js=read('auth_box.js')
if control:
    crypto_js='function sealForm(form,admin){const api=payload=>requestControl(payload,admin);'+crypto_js+'return seal(form)}\n'
    ui=read('../control/account.js')+'\n'+shared+'\nroute();'
s=s.replace('Создайте аккаунт и подтвердите почту или Telegram. Для подключения напишите @iuanvl в Telegram.', 'Регистрация доступна по одобренному приглашению. Подтвердите аккаунт через Telegram и дождитесь активации подписки.')
# Start essential UI before animation or font data. Separate script boundaries
# ensure an unavailable canvas cannot break the account or status requests.
animation, = re.findall(r'<script>(.*?)</script>',s,re.S)
app='(()=>{'+crypto_js+ui+read('guide.js')+read('connection.js')+'})();'
visuals='(()=>{try{'+animation+'}catch{const p=document.querySelector(".pause");if(p)p.hidden=true}})();'
if not control:
    s=s.replace('<div class="wrap">','<canvas id="graphite" aria-hidden="true"></canvas><div class="wrap">',1)
    s=s.replace('<a id="enter"', '<button id="appearance" type="button" aria-label="Светлая тема">☼</button><a id="enter"',1)
    s=s.replace('Для видео, звонков и работы. С отдельными профилями для обхода белых списков.', 'Одна подписка для телефона и компьютера. Выберите устройство и подключитесь через INCY.')
    s=s.replace('</header>', '</header><nav id="quick" aria-label="Разделы"><a href="#top">Главная</a><a href="#setup">Настройка</a><a href="#questions">Вопросы</a><a href="#account">Кабинет</a></nav>',1)
    visuals='(()=>{'+read('glass.js').replace('WALLPAPER_DATA',base64.b64encode((root/'glass.webp').read_bytes()).decode())+'})();'
s=s.replace('<script>'+animation+'</script>', '<script>'+app+'</script><script>'+visuals+'</script><!--fonts-->')

# Keep the static page self-contained on both TLS listeners.
font = base64.b64encode((root/'M.woff2').read_bytes()).decode('ascii')
face = '@font-face{font-family:M;src:url(data:font/woff2;base64,' + font + ') format("woff2");font-weight:200 800;font-display:swap}'
flags = base64.b64encode((root/'TwemojiCountryFlags.woff2').read_bytes()).decode('ascii')
face += '@font-face{font-family:Flags;src:url(data:font/woff2;base64,'+flags+') format("woff2");unicode-range:U+1F1E6-1F1FF}'
styles = '\n'.join([read('base.css'), read('ui.css'), read('guide.css'), read('connection.css')])
if not control:
    styles+='\n'+read('glass.css')
s=s.replace('<!--fonts-->','<style>'+face+'</style>')

def source_hash(text):
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode('ascii') + "'"

policy = (f"default-src 'none'; script-src {source_hash(app)} {source_hash(visuals)}; style-src {source_hash(styles)} {source_hash(face)}; "
          "font-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'")
meta = f'<meta http-equiv="Content-Security-Policy" content="{policy}"><meta name="referrer" content="no-referrer">'
s = s.replace('<!--styles-->', meta + '<style>' + styles + '</style>')
(root/('control.html' if control else 'index.html')).write_text(s)
