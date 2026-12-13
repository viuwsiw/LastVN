from pathlib import Path
import re
import base64, hashlib
root=Path(__file__).parent
read=lambda name:(root/name).read_text()
s=read('base.html').replace('<!--connection-->',read('connection.html'))
s=re.sub(r'</nav>.*?</header>','</nav><button type="button" id="toggle" aria-expanded="false" aria-controls="menu">Меню</button><a id="enter" class="glass pill" href="#account">Личный кабинет</a></header><div id="landing">',s)
s=s.replace('href="https://t.me/iuanvl">Получить доступ','href="#register">Получить доступ')
s=s.replace('Напишите @iuanvl в Telegram и укажите своё устройство. Я помогу выбрать приложение и добавить персональную ссылку на подписку.', 'Создайте аккаунт и подтвердите почту или Telegram. Для подключения напишите @iuanvl в Telegram. Если у вас уже есть подписка, войдите в личный кабинет.')
s=s.replace('<!--guide-->',read('guide.html'))
faq=s[s.index('<section id="faq">'):s.index('<footer>')]
sections=read('sections.html').replace('<!--FAQ-->',faq.replace('<h2>Вопросы</h2>',''))
s=s.replace(faq,'</div>'+sections).replace('href="#faq"','href="#questions"')
s=s.replace('</script>',';(()=>{'+read('auth_box.js')+read('ui.js')+read('guide.js')+read('connection.js')+'})();</script>')

# Keep the static page self-contained on both TLS listeners.
font = base64.b64encode((root/'M.woff2').read_bytes()).decode('ascii')
face = '@font-face{font-family:M;src:url(data:font/woff2;base64,' + font + ') format("woff2");font-weight:200 800;font-display:swap}'
flags = base64.b64encode((root/'TwemojiCountryFlags.woff2').read_bytes()).decode('ascii')
face += '@font-face{font-family:Flags;src:url(data:font/woff2;base64,'+flags+') format("woff2");unicode-range:U+1F1E6-1F1FF}'
styles = '\n'.join([face, read('base.css'), read('ui.css'), read('guide.css'), read('connection.css')])
script, = re.findall(r'<script>(.*?)</script>', s, re.S)

def source_hash(text):
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode('ascii') + "'"

policy = (f"default-src 'none'; script-src {source_hash(script)}; style-src {source_hash(styles)}; "
          "font-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'")
meta = f'<meta http-equiv="Content-Security-Policy" content="{policy}"><meta name="referrer" content="no-referrer">'
s = s.replace('<!--styles-->', meta + '<style>' + styles + '</style>')
(root/'index.html').write_text(s)
