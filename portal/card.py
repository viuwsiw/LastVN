def card(nick, used, quota, rate, route, has_transports=False, *, uploaded=None, has_ru_split=False):
    if not CENTRAL_DE:
        return classic_card(nick, used, quota, rate, route, has_transports,
                            uploaded=uploaded, has_ru_split=has_ru_split)
    old = classic_card(nick, used, quota, rate, route, has_transports,
                       uploaded=uploaded, has_ru_split=has_ru_split).decode()
    logo = """<svg viewBox="0 0 256 256" width="36" fill="currentColor"><path d="M88 80V0H256V168H184V132H220V36H124V80Z M0 212V44H80V80H36V212Z M44 256V88H212V124H80V220H176V176H212V256Z M88 212V132H168V168H124V212Z"/></svg>"""
    top = f"""<nav><a class="home" href="https://lastvn.ru/" rel="noreferrer">{logo} LastVN</a><a href="https://lastvn.ru/#account" rel="noreferrer">Личный кабинет</a></nav>
    <header><p class="country">● &nbsp; ГЕРМАНИЯ</p><h1>Моя подписка</h1>
    <p class="account">Логин &nbsp; <strong>{escape(nick)}</strong><button id="refresh">↻ Обновить</button></p></header>"""
    tools = """<button type="button" id="showQR">QR-код</button>
    <dialog id="qr" aria-labelledby="qrTitle"><h2 id="qrTitle">Перенос подписки</h2><figure></figure>
    <p>Отсканируйте код в приложении VPN. Он даёт доступ к вашей подписке. Не делитесь им.</p><button>Закрыть</button></dialog>"""
    page = re.sub(r'<header>.*?</header>',lambda _:top,old,count=1,flags=re.S)
    page = page.replace('</head>','<style>'+PORTAL_CSS+'</style></head>')
    page = page.replace('Скопировать подписку</button>', 'Скопировать подписку</button>'+tools)
    page = page.replace('Открыть профиль</a>', 'Скачать профиль</a>').replace('<a href="'+escape(route,quote=True)+'?format=profile"', '<a download="LastVN.txt" href="'+escape(route,quote=True)+'?format=profile"')
    guide = '<h2 class="setupTitle">Как подключить устройство</h2>'+PORTAL_GUIDE
    help_links = '<footer class="help"><a href="https://lastvn.ru/#questions" rel="noreferrer">Вопросы</a><a href="https://lastvn.ru/" rel="noreferrer">lastvn.ru</a><a href="https://t.me/iuanvl" rel="noreferrer">Поддержка</a><a href="https://t.me/last_vn" rel="noreferrer">Группа LastVN</a></footer>'
    page = page.replace('</main>',guide+help_links+'</main>')
    return page.replace('<script>'+SCRIPT+'</script>', '<script>'+PORTAL_JS+'</script>').encode()
