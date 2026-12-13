from pathlib import Path
import re
root=Path(__file__).parent
read=lambda name:(root/name).read_text()
s=read('base.html')
brand=re.search(r'<a class="brand".*?</a>',s)[0]
s=re.sub(r'</nav>.*?</header>','</nav><button type="button" id="toggle" aria-expanded="false" aria-controls="menu">Меню</button><button id="enter" class="glass pill">Войти</button></header>',s)
s=s.replace('href="https://t.me/iuanvl">Получить доступ','href="#account">Получить доступ')
s=s.replace('Напишите @iuanvl в Telegram и укажите своё устройство. Я помогу выбрать приложение и добавить персональную ссылку на подписку.', 'Создайте аккаунт и подтвердите почту. Для подключения напишите @iuanvl в Telegram. Если у вас уже есть подписка, нажмите «Войти».')
s=s.replace('<!--guide-->',read('guide.html'))
s=s.replace('</style>',read('ui.css')+read('guide.css')+'</style>').replace('</main>',f'</main><dialog class="glass">{brand}<button type="button" class="glass close" aria-label="Закрыть" data-go="close">×</button><form></form></dialog>')
s=s.replace('</script>',read('ui.js')+read('guide.js')+'</script>')
(root/'index.html').write_text(s)
