def card(nick, used, quota, rate, route, has_transports=False, *, uploaded=None, has_ru_split=False):
    if not CENTRAL_DE:
        return classic_card(nick, used, quota, rate, route, has_transports,
                            uploaded=uploaded, has_ru_split=has_ru_split)
    traffic = f"{number(used / GIB)} ГиБ" if used is not None else "Нет данных"
    quota_label = f"{number(quota / GIB)} ГиБ" if quota else "Безлимит"
    speed_label = f"{rate} Мбит/с" if rate else "Без ограничения"
    upload_line = f'<p class="small">Отправлено {number(uploaded / GIB)} ГиБ</p>' if uploaded is not None else ""
    split_button = (f'<button type="button" data-format="ru-nl">Скопировать {SPLIT_LABEL}</button>'
                    if has_ru_split else "")
    if quota and used is not None:
        proportion = max(0, min(100, int((used + (uploaded or 0)) * 100 / quota)))
        usage_detail = ("Квота исчерпана" if used + (uploaded or 0) >= quota
                        else f"Осталось {number((quota - used - (uploaded or 0)) / GIB)} ГиБ")
        usage_bar = f'<progress value="{proportion}" max="100" aria-label="Использовано квоты"></progress>'
    else:
        usage_detail = "Лимит объёма не задан" if not quota else "Данные счётчика пока недоступны"
        usage_bar = ""
    transports = ""
    if DE_ONLY:
        transports = """<section class="profiles"><h2>Профили VLESS</h2>
<ul><li>WebSocket ⚡</li><li>TCP + REALITY</li><li>gRPC</li></ul>
<h2>Split · Download | Upload</h2><ul><li>🇷🇺 RU | 🇩🇪 DE</li><li>🇩🇪 DE | 🇷🇺 RU</li></ul></section>"""
    elif has_transports:
        transports = f"""<section class="profiles"><h2>Профили VLESS</h2>
<ul><li>XHTTP + REALITY</li><li>TCP + REALITY</li><li>WebSocket + TLS</li>
<li>gRPC + TLS</li><li>Hysteria + TLS</li></ul>
<a href="{escape(route, quote=True)}?format=hysteria">Скачать Hysteria для Xray</a></section>"""
    if CENTRAL_DE and EXTERNAL.is_file():
        transports += '<section class="profiles"><h2>Дополнительные профили</h2><ul>' + "".join(
            f"<li>{label}</li>" for label in EXTERNAL_LABELS) + "</ul></section>"
    logo = """<svg viewBox="0 0 256 256" width="36" fill="currentColor"><path d="M88 80V0H256V168H184V132H220V36H124V80Z M0 212V44H80V80H36V212Z M44 256V88H212V124H80V220H176V176H212V256Z M88 212V132H168V168H124V212Z"/></svg>"""
    top = f"""<nav><a class="home" href="https://lastvn.ru/" rel="noreferrer">{logo} LastVN</a><a href="https://lastvn.ru/#account" rel="noreferrer">Личный кабинет</a></nav>
    <header><p class="country">● &nbsp; ГЕРМАНИЯ</p><h1>Моя подписка</h1>
    <p class="account">Логин &nbsp; <strong>{escape(nick)}</strong><button id="refresh">↻ Обновить</button></p></header>"""
    tools = """<button type="button" id="showQR">QR-код</button>
    <dialog id="qr" aria-labelledby="qrTitle"><h2 id="qrTitle">Перенос подписки</h2><figure></figure>
    <p>Отсканируйте код в приложении VPN. Он даёт доступ к вашей подписке. Не делитесь им.</p><button>Закрыть</button></dialog>"""
    return f"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="referrer" content="no-referrer"><meta name="robots" content="noindex,nofollow">
<title>Подписка · LastVN</title><style>{PORTAL_CSS}</style></head>
<body><main data-ui="glass-subscription">
{top}
<section class="glass plan">
<div class="metrics">
<div><h2 id="download">Скачано</h2><strong>{traffic}</strong>{upload_line}</div>
<div><h2>Общая квота</h2><strong>{quota_label}</strong><p>{usage_detail}</p>{usage_bar}</div>
<div><h2>Скорость</h2><strong>{speed_label}</strong></div>
</div>
<div class="connect"><h2>Подключение</h2><p>Откройте подписку в INCY или скопируйте ссылку для другого приложения.</p></div>
<div class="actions">
<button type="button" data-format="">Скопировать подписку</button>{tools}
{split_button}<a download="LastVN.txt" href="{escape(route,quote=True)}?format=profile">Скачать профиль</a>
</div>
<div role="status" id="notice"></div>
</section>
{transports}
<h2 class="setupTitle">Подключение устройства</h2>
{PORTAL_GUIDE}
<footer><a href="https://lastvn.ru/#questions">Вопросы</a><a href="https://t.me/iuanvl">Поддержка</a><a href="https://t.me/last_vn">Группа LastVN</a></footer>
</main><script>{PORTAL_JS}</script></body></html>""".encode()
