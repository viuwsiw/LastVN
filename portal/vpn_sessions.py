"""Owner-only VPN activity. No raw IP, user agent or token in the snapshot."""
import hashlib
import json
from pathlib import Path
import re
import socket
import time
import unicodedata

import monitor
import visits

ROOT = Path('/run/lastvn-data')
SNAP = ROOT / 'vpn-sessions.json'
SOCK = ROOT / 'profile-event.sock'
listener = None
seen = {}
downloads = {}


def clean(value):
    value = ''.join(c for c in value if not unicodedata.category(c).startswith('C'))
    return ' '.join(value.split())[:55]


def model(header, ua):
    try:
        header = header.encode('latin1').decode('utf8')
    except UnicodeError:
        pass
    explicit = clean(header).strip('" ')
    if explicit and explicit.lower() not in ('unknown', 'null', 'undefined', 'none'):
        return explicit
    android = re.search(r'Android [^;()]+;\s*(?:[a-z]{2}[-_][A-Z]{2};\s*)?([^;()]+?) Build/', ua)
    if android and android[1] != 'K':
        return clean(android[1])
    apple = re.search(r'\b(?:iPhone|iPad)\d{1,2},\d{1,2}\b', ua)
    if apple:
        return apple[0]
    for family in ('iPhone', 'iPad', 'Android', 'Windows', 'Macintosh', 'Linux'):
        if family in ua:
            return family + ' · модель неизвестна'
    return 'модель неизвестна'


def listen():
    global listener
    if listener is None:
        SOCK.unlink(missing_ok=True)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        s.setblocking(False)
        s.bind(str(SOCK))
        SOCK.chmod(0o600)
        listener = s


def collect(accounts, policy):
    listen()
    now = int(time.time())
    keys = {hashlib.sha256(v['token'].encode()).hexdigest(): n for n,v in accounts.items()
            if v.get('active') and v.get('token')}
    for k in list(downloads):
        if k[0] not in keys or now - downloads[k]['time'] >= 86400:
            del downloads[k]
    for _ in range(64):
        try:
            packet = listener.recv(8192)
        except BlockingIOError:
            break
        try:
            key, stamp, ip, device, ua, hwid, platform, version = json.loads(packet)
            if key in keys and 0 <= now - stamp <= 60:
                client = 'INCY' if 'incy' in ua.lower() else 'Happ' if 'happ' in ua.lower() else ''
                if not (client or hwid or device or platform):
                    continue
                identity = (key, hwid or 'unknown:'+client)
                downloads.pop(identity, None)
                downloads[identity] = dict(time=stamp, model=model(device, ua), client=client,
                    platform=clean(platform+' '+version), city=clean(visits.describe(ip)['city']),
                    identified=bool(hwid))
                if len(downloads)>4096:
                    del downloads[next(iter(downloads))]
        except (ValueError, TypeError, AttributeError, KeyError):
            continue
    profiles = {}
    devices = []
    for (key,_),info in reversed(downloads.items()):
        profiles.setdefault(key, info)
        devices.append(dict(name=keys[key], profile=info))
    try:
        text = monitor.PROM.read_text()
    except OSError:
        text = ''
    stamp = 0
    counts = {}
    if 'connections' in monitor.qos(text, now):
        stamp = int(re.search(r'^lastvn_sample_timestamp_seconds (\d+)$',text,re.M)[1])
        counts = {int(p): int(n) for p,n in re.findall(r'^lastvn_connections\{port="(\d+)"\} (\d+)$',text,re.M)}
    rates = {(int(p),d): float(v)/1e6 for p,d,v in re.findall(
        r'^lastvn_bps\{port="(\d+)",direction="(upload|download)"\} ([\d.]+)$',text,re.M)}
    rows = []
    current = {}
    for key, name in keys.items():
        port = policy.get(name, {}).get('port')
        count = counts.get(port, 0)
        if not count:
            continue
        start, last = seen.get(key, (stamp, stamp))
        if not 0 <= stamp-last <= 20:
            start = stamp
        current[key] = start, stamp
        rows.append(dict(name=name, start=start, count=count,
                         download=rates.get((port,'download')), upload=rates.get((port,'upload')),
                         profile=profiles.get(key)))
    if stamp:
        seen.clear()
        seen.update(current)
    tmp = SNAP.with_suffix('.tmp')
    tmp.write_text(json.dumps(dict(updated=now, devices=devices, stamp=stamp, rows=sorted(rows,key=lambda r:r['name'].casefold()))))
    tmp.chmod(0o640)
    tmp.replace(SNAP)
    if stamp or saved is None or now//60 != saved[0]:
        archive(rows, stamp, now)
        if stamp:
            latest.clear()
            latest.update({(r['name'],r['start']):stamp for r in rows})


def publish(accounts, policy):
    try:
        collect(accounts, policy)
    except Exception as exc:
        print('VPN activity unavailable', type(exc).__name__, flush=True)


# The service owns this directory. The portal group has read-only access.
HISTORY = Path('/var/lib/lastvn-sessions/history.sqlite')
saved = None


def archive(rows, stamp, now):
    global saved
    from contextlib import closing
    import sqlite3
    batch = []
    for row in rows:
        profile = row['profile']
        device = profile['model'] if profile else ''
        batch.append((row['name'], row['start'], device, stamp))
    signature = (now//60, tuple(x[:3] for x in batch))
    if signature == saved:
        return
    with closing(sqlite3.connect(HISTORY, timeout=.25)) as db, db:
        db.execute("""CREATE TABLE IF NOT EXISTS sessions(
            name TEXT NOT NULL, start INTEGER NOT NULL, model TEXT NOT NULL,
            last INTEGER NOT NULL, PRIMARY KEY(name,start))""")
        db.execute('CREATE INDEX IF NOT EXISTS by_end ON sessions(last DESC)')
        # Flush final samples even for a session lasting less than one minute.
        if saved:
            db.executemany('UPDATE sessions SET last=max(last,?) WHERE name=? AND start=?',
                           [(last,name,start) for (name,start),last in latest.items()])
        db.executemany("""INSERT INTO sessions VALUES(?,?,?,?)
            ON CONFLICT(name,start) DO UPDATE SET last=max(last,excluded.last),
            model=CASE WHEN excluded.model='' THEN model ELSE excluded.model END""", batch)
        db.execute('DELETE FROM sessions WHERE last<=?', (now-86400,))
    saved = signature


latest = {}


def history(page):
    import sqlite3
    from contextlib import closing
    now = int(time.time())
    cutoff = now-86400
    nav = [[('↻ Обновить', f'm:history:{page}')],
           [('‹ Сессии VPN','m:sessions:0'), ('Админ-панель','live')]]
    live = set()
    try:
        snap = json.loads(SNAP.read_text())
        if 0 <= now-snap['stamp'] <= 20:
            live = {(r['name'],r['start']) for r in snap['rows']}
    except (OSError, KeyError, TypeError, ValueError):
        pass
    try:
        with closing(sqlite3.connect(HISTORY.as_uri()+'?mode=ro', uri=True, timeout=.35)) as db:
            rows = db.execute("""SELECT name,start,model,last FROM sessions WHERE last>?
                ORDER BY last DESC,start DESC,name LIMIT 9 OFFSET ?""", (cutoff, page*8)).fetchall()
    except sqlite3.Error:
        return 'История VPN временно недоступна.', nav
    def clock(t):
        return time.strftime('%d.%m %H:%M:%S', time.gmtime(t+10800))
    lines = ['История VPN · 24 часа · МСК', '№ · Логин · Модель · Длительность · Период']
    for number,(name,start,device,last) in enumerate(rows[:8], page*8+1):
        active = (name,start) in live
        end = snap['stamp'] if active else last
        mins,sec = divmod(max(0,end-start),60)
        hours,mins = divmod(mins,60)
        until = 'сейчас' if active else clock(end)
        lines += ['', f"{number} · {name} · {device or '—'}",
                  f'{hours:02}:{mins:02}:{sec:02} · {clock(start)} — {until}']
    if rows:
        lines += ['', 'По замерам аккаунта. Модель из обновления подписки может отличаться от подключённого устройства.']
    else:
        lines.append('На этой странице пока нет сессий.')
    steps = []
    if page:
        steps.append(('← Назад',f'm:history:{page-1}'))
    if len(rows)>8:
        steps.append(('Далее →',f'm:history:{page+1}'))
    if steps:
        nav.insert(0,steps)
    return '\n'.join(lines),nav


def report(page, mode):
    if mode == 'history':
        return history(page)
    devices = mode == 'devices'
    nav = [[('↻ Обновить', f'm:{mode}:{page}')],
           [('🕘 История за 24 часа','m:history:0')],
           [('📶 Сессии VPN','m:sessions:0') if devices else ('📱 Устройства','m:devices:0')],
           [('‹ Админ-панель','live')]]
    try:
        data = json.loads(SNAP.read_text())
        stamp = data['updated' if devices else 'stamp']
        rows = data['devices' if devices else 'rows']
        if not 0 <= time.time()-stamp <= 20:
            raise ValueError
    except (OSError, KeyError, TypeError, ValueError):
        return 'VPN · Нет свежих данных.', nav
    page = min(page, max(0, (len(rows)-1)//6))
    lines = (['Устройства · Обновления подписок за сутки', 'Список не показывает статус подключения.']
             if devices else [f'VPN · Подключено аккаунтов — {len(rows)}',
                              'Длительность по замерам QoS с начала наблюдения.'])
    for row in rows[page*6:page*6+6]:
        lines += ['', '👤 '+row['name']]
        if not devices:
            minutes, sec = divmod(stamp-row['start'],60)
            hours, minutes = divmod(minutes,60)
            lines[-1] += f"  ·  ⏱ {hours:02}:{minutes:02}:{sec:02}"
            from live_admin import speed
            lines.append(speed(row))
            lines.append(f"Соединений — {row['count']}")
        info = row['profile']
        if info:
            when = time.strftime('%d.%m %H:%M', time.gmtime(info['time']+10800))
            detail = ' · '.join(filter(None,[info['client'],info['platform']]))
            if detail:
                lines.append(detail)
            lines += ['📱 '+info['model'], '📍 '+(info['city'] or 'город неизвестен'),
                      f'Обновление подписки · {when} МСК']
            if devices and not info['identified']:
                lines.append('Без ID · последняя загрузка клиента')
        else:
            lines.append('Нет данных об устройстве и городе за сутки.')
    if rows:
        lines += ['', 'Модель и примерный город по IP относятся к загрузке подписки. '
                  'Один логин может использоваться на нескольких устройствах.', 'Геоданные © DB-IP.com']
    elif devices:
        lines.append('Ждём обновления подписок в INCY или Happ.')
    steps = []
    if page:
        steps.append(('← Назад', f'm:{mode}:{page-1}'))
    if len(rows)>6*(page+1):
        steps.append(('Далее →', f'm:{mode}:{page+1}'))
    if steps:
        nav.insert(0, steps)
    return '\n'.join(lines), nav
