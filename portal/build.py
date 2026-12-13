from pathlib import Path
import re
root=Path(__file__).parent
read=lambda name:(root/name).read_text()
s=read('base.html')
s=re.sub(r'</nav>.*?</header>','</nav><button type="button" id="toggle" aria-expanded="false" aria-controls="menu">Меню</button><a id="enter" class="glass pill" href="#account">Личный кабинет</a></header><div id="landing">',s)
s=s.replace('href="https://t.me/iuanvl">Получить доступ','href="#register">Получить доступ')
s=s.replace('Напишите @iuanvl в Telegram и укажите своё устройство. Я помогу выбрать приложение и добавить персональную ссылку на подписку.', 'Создайте аккаунт и подтвердите почту или Telegram. Для подключения напишите @iuanvl в Telegram. Если у вас уже есть подписка, войдите в личный кабинет.')
s=s.replace('<!--guide-->',read('guide.html'))
faq=s[s.index('<section id="faq">'):s.index('<footer>')]
sections=read('sections.html').replace('<!--FAQ-->',faq.replace('<h2>Вопросы</h2>',''))
s=s.replace(faq,'</div>'+sections).replace('href="#faq"','href="#questions"')
s=s.replace('</style>',read('ui.css')+read('guide.css')+'</style>')
s=s.replace('</script>',read('ui.js')+read('guide.js')+'</script>')
(root/'index.html').write_text(s)
