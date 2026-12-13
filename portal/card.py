def card(nick, used, quota, rate, route, has_transports=False, *, uploaded=None, has_ru_split=False):
    if not CENTRAL_DE:
        return classic_card(nick, used, quota, rate, route, has_transports,
                            uploaded=uploaded, has_ru_split=has_ru_split)
    old = classic_card(nick, used, quota, rate, route, has_transports,
                       uploaded=uploaded, has_ru_split=has_ru_split).decode()
    logo = """<svg viewBox="0 0 256 256" width="36" fill="currentColor"><path d="M88 80V0H256V168H184V132H220V36H124V80Z M0 212V44H80V80H36V212Z M44 256V88H212V124H80V220H176V176H212V256Z M88 212V132H168V168H124V212Z"/></svg>"""
    top = f"""<nav><a class="home" href="/">{logo} LastVN</a><a href="/#account">Личный кабинет</a></nav>
    <header><p class="country">● &nbsp; ГЕРМАНИЯ</p><h1>Моя подписка</h1>
    <p class="account">Логин &nbsp; <strong>{escape(nick)}</strong><button id="refresh">↻ Обновить</button></p></header>"""
    css = """<style>
    :root{--accent:#8af2df;--line:#c2eeff2a;--ink:#f7fbff;--muted:#b4c5d4;--panel:#16293b80}
    body{padding:30px 5% 70px;background:radial-gradient(ellipse at 86% 30%,#115160,transparent 46%),linear-gradient(125deg,#040911,#0a1726);background-attachment:fixed}
    nav,nav span{display:flex;align-items:center;gap:12px}nav{justify-content:space-between;margin-bottom:50px}
    nav span{font-size:23px;font-weight:800;letter-spacing:-1px}nav svg{color:var(--accent)}
    nav a{font-size:14px;text-decoration:none;padding:10px 15px;border-radius:32px;color:#fff}
    header{gap:4px;margin-bottom:26px}.country{font-size:12px;letter-spacing:2px;color:var(--accent)}
    .card,.metric,nav a,.profiles li{border:1px solid var(--line);background:linear-gradient(120deg,#d9ffff14,#97d4ff04),#0a1a2655;box-shadow:inset 0 1px 1px #efffff26;backdrop-filter:blur(20px)}
    .card{position:relative;overflow:hidden}.card:after{content:"";position:absolute;inset:0 0 0 40%;pointer-events:none;background:repeating-radial-gradient(ellipse 75% 55% at 65% 125%,transparent 0 6px,#6feeee42 7px, transparent 8px);transform:rotate(-25deg) scale(1.7);mask-image:linear-gradient(90deg,transparent 32%,black);animation:float 7s ease-in-out infinite alternate}
    @keyframes float{to{transform:rotate(-13deg) scale(1.9)}}@media(prefers-reduced-motion:reduce){.card:after{animation:none}}
    .usage{background:linear-gradient(115deg,#c8fffa,#57e7d4,#4dbeff);color:transparent;background-clip:text}
    .actions button{background:linear-gradient(120deg,#bcfff7,#6cead7);color:#082129;border-radius:32px;padding:15px 23px}
    .profiles li{border-radius:16px;padding:9px 14px;color:#effaff}.profiles h2{margin-top:22px}
    @media(max-width:500px){nav{margin-bottom:28px}nav a{font-size:13px}nav span{font-size:19px}.metric{padding:15px}.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}.metric p{font-size:16px}.actions{justify-content:center}.actions button{width:100%}}
    </style>"""
    tools = """<button type="button" id="showQR">QR-код</button>
    <dialog id="qr" aria-labelledby="qrTitle"><h2 id="qrTitle">Перенос подписки</h2><figure></figure>
    <p>Отсканируйте код в приложении VPN. Он даёт доступ к вашей подписке. Не делитесь им.</p><button>Закрыть</button></dialog>"""
    page = re.sub(r'<header>.*?</header>',lambda _:top,old,count=1,flags=re.S)
    page = page.replace('</head>',css+'<style>'+PORTAL_CSS+'</style></head>')
    page = page.replace('Скопировать подписку</button>', 'Скопировать подписку</button>'+tools)
    page = page.replace('Открыть профиль</a>', 'Скачать профиль</a>').replace('<a href="'+escape(route,quote=True)+'?format=profile"', '<a download="LastVN.txt" href="'+escape(route,quote=True)+'?format=profile"')
    guide = '<h2 class="setupTitle">Как подключить устройство</h2>'+PORTAL_GUIDE
    help_links = '<footer class="help"><a href="/#questions">Вопросы</a><a href="https://lastvn.ru/" rel="noreferrer">lastvn.ru</a><a href="https://92-243-74-67.sslip.io/" rel="noreferrer">92-243-74-67.sslip.io</a><a href="https://t.me/iuanvl" rel="noreferrer">Поддержка</a><a href="https://t.me/last_vn" rel="noreferrer">Группа LastVN</a></footer>'
    page = page.replace('</main>',guide+help_links+'</main>')
    return page.replace('<script>'+SCRIPT+'</script>', '<script>'+PORTAL_JS+'</script>').encode()
