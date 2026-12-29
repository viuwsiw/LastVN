"""Portal connection information and opt-in support reports."""
import ipaddress
import re
import threading
import time
from contextlib import closing
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS portal_options(id INTEGER PRIMARY KEY CHECK(id=1), enabled INTEGER NOT NULL);
INSERT OR IGNORE INTO portal_options VALUES(1,0);
CREATE TABLE IF NOT EXISTS portal_visits(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL,
    ip TEXT, country TEXT, cc TEXT, city TEXT, ua TEXT, device TEXT, model TEXT);
"""
TTL = 7*86400
DB = Path(__file__).with_name('city.mmdb')
try:
    import maxminddb
    reader = maxminddb.open_database(str(DB),mode=maxminddb.MODE_MMAP)
except (ImportError, OSError, ValueError, RuntimeError):
    reader = None


def clean(text,n):
    return ' '.join(text.split())[:n]


def describe(ip):
    result=dict(ip='',country='',city='',cc='')
    try:
        addr=ipaddress.ip_address(ip)
    except ValueError:
        return result
    addr=getattr(addr,'ipv4_mapped',None) or addr
    if not addr.is_global or addr.is_multicast:
        return result
    result['ip']=str(addr)
    if reader:
        try:
            info=reader.get(str(addr)) or {}
        except (ValueError, OSError, RuntimeError, maxminddb.InvalidDatabaseError):
            return result
        for key in ('country','city'):
            names=info.get(key,{}).get('names',{})
            result[key]=names.get('ru') or names.get('en','')
        result['cc']=info.get('country',{}).get('iso_code','')
    return result


def purge(db):
    with db:
        db.execute('DELETE FROM portal_presence WHERE last<=?',(time.time()-86400,))
        db.execute('DELETE FROM portal_visits WHERE ts<=?',(time.time()-TTL,))


def start_cleanup(connect):
    def loop():
        while True:
            try:
                with closing(connect()) as db:
                    purge(db)
            except Exception:
                print('Portal visit cleanup failed',flush=True)
            time.sleep(900)
    threading.Thread(target=loop,daemon=True).start()


def enabled(db):
    return bool(db.execute('SELECT enabled FROM portal_options WHERE id=1').fetchone()[0])


def public(db,form,ip,ua,check,throttle):
    info=describe(ip)
    if form['op']=='share_connection':
        check(form.get('consent')=='yes' and info['ip'],'Нужно согласие и доступный публичный IP.')
        throttle(db,'visit:'+info['ip'],3,3600)
        throttle(db,'visit-global',300,3600)
        with db:
            db.execute('BEGIN IMMEDIATE')
            check(enabled(db),'Приём данных отключён.')
            db.execute('INSERT INTO portal_visits(ts,ip,country,cc,city,ua,device,model) VALUES(?,?,?,?,?,?,?,?)',
                (int(time.time()),info['ip'],info['country'],info['cc'],info['city'],
                 clean(ua,512),clean(form.get('device',''),100),clean(form.get('model',''),100)))
            db.execute('DELETE FROM portal_visits WHERE id <= (SELECT id FROM portal_visits ORDER BY id DESC LIMIT 1 OFFSET 1000)')
    return dict(info,enabled=enabled(db))


def admin(db,form,check):
    action=form.get('action','list')
    check(action in ('list','on','off','clear'))
    purge(db)
    with db:
        if action in ('on','off'):
            db.execute('UPDATE portal_options SET enabled=? WHERE id=1',(int(action=='on'),))
        if action=='clear':
            db.execute('DELETE FROM portal_visits')
    cursor=form.get('before','')
    check(not cursor or re.fullmatch('[1-9][0-9]{0,17}',cursor))
    rows=db.execute('SELECT * FROM portal_visits WHERE id<? ORDER BY id DESC LIMIT 31',
                    (int(cursor or 2**63-1),)).fetchall()
    return dict(enabled=enabled(db),rows=[dict(row) for row in rows[:30]],more=len(rows)>30)

# Days roll over at midnight in Moscow. Only daily aggregates are permanent.
SCHEMA += """
CREATE TABLE IF NOT EXISTS portal_days(day INTEGER PRIMARY KEY, browsers INTEGER DEFAULT 0,
    visits INTEGER DEFAULT 0, logins INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS portal_presence(browser TEXT PRIMARY KEY, last INTEGER);
CREATE INDEX IF NOT EXISTS portal_recent ON portal_presence(last);
CREATE TABLE IF NOT EXISTS portal_signed(name TEXT PRIMARY KEY REFERENCES users(name) ON DELETE CASCADE,
    last INTEGER NOT NULL);
"""


def day(ts):
    return int(ts+10800)//86400


def signed(db,name):
    now=int(time.time())
    db.execute('INSERT INTO portal_login_counts VALUES(?,1) ON CONFLICT(name) DO UPDATE SET n=n+1',(name,))
    db.execute('INSERT INTO portal_signed VALUES(?,?) ON CONFLICT(name) DO UPDATE SET last=excluded.last',(name,now))
    db.execute('INSERT INTO portal_days(day,logins) VALUES(?,1) ON CONFLICT(day) DO UPDATE SET logins=logins+1',(day(now),))


def presence(db,token,check):
    check(re.fullmatch('[a-f0-9]{32}',token))
    now=int(time.time())
    with db:
        db.execute('BEGIN IMMEDIATE')
        prev=db.execute('SELECT last FROM portal_presence WHERE browser=?',(token,)).fetchone()
        if prev and now-prev[0]<30 and day(prev[0])==day(now):
            return
        if not prev and db.execute('SELECT count(*) FROM portal_presence').fetchone()[0]>=50000:
            return
        first=not prev or day(prev[0])!=day(now)
        visit=first or now-prev[0]>=1800
        db.execute('INSERT OR REPLACE INTO portal_presence VALUES(?,?)',(token,now))
        db.execute('''INSERT INTO portal_days(day,browsers,visits) VALUES(?,?,?)
            ON CONFLICT(day) DO UPDATE SET browsers=browsers+excluded.browsers,visits=visits+excluded.visits''',
            (day(now),int(first),int(visit)))


def stats(db):
    if type(db).__module__=='pg_accounts' and type(db).__name__=='AccountDB':
        try:
            from stats_cache import summary
        except ImportError:
            pass
        else:
            return summary(db,day(time.time()),_stats)
    return _stats(db)


def _stats(db):
    now=int(time.time())
    today=day(now)
    totals=db.execute('SELECT coalesce(sum(visits),0),coalesce(sum(logins),0) FROM portal_days').fetchone()
    recent={r['day']:dict(r) for r in db.execute('SELECT * FROM portal_days WHERE day BETWEEN ? AND ?',(today-6,today))}
    return dict(total=totals[0],logins=totals[1],
        accounts=db.execute('SELECT count(*) FROM portal_signed JOIN users USING(name)').fetchone()[0],
        active=db.execute('SELECT count(*) FROM portal_presence WHERE last>?',(now-300,)).fetchone()[0],
        days=[recent.get(d,dict(day=d,browsers=0,visits=0,logins=0)) for d in range(today-6,today+1)])

# Per-account counts begin at deployment. Older aggregate totals stay intact.
SCHEMA += """
CREATE TABLE IF NOT EXISTS portal_login_counts(name TEXT PRIMARY KEY, n INTEGER NOT NULL);
CREATE TRIGGER IF NOT EXISTS clear_portal_activity AFTER DELETE ON users BEGIN
    DELETE FROM portal_login_counts WHERE name=OLD.name;
    DELETE FROM portal_signed WHERE name=OLD.name;
END;
"""


def bot_report(db, action):
    nav = [[('Сводка сайта','web'),('Входы по аккаунтам','web:0')],[('‹ Админ-панель','live')]]
    if action in ('web','/web'):
        s=stats(db)
        lines=['LastVN · Сайт · МСК',f"Браузеров за 5 минут: {s['active']}",
               f"Визитов всего: {s['total']} · Входов: {s['logins']}",
               f"Аккаунтов с входом: {s['accounts']}",'', 'Дата · браузеры / визиты / входы']
        for d in reversed(s['days']):
            date=time.strftime('%d.%m',time.gmtime(d['day']*86400))
            lines.append(f"{date}   {d['browsers']} / {d['visits']} / {d['logins']}")
        lines.append('Браузеры считаются отдельно за каждый день.')
        nav[0][0]=('↻ Обновить','web')
    else:
        page=int(action.split(':')[1])
        rows=db.execute("""SELECT s.name,s.last,c.n FROM portal_signed s JOIN users USING(name)
            LEFT JOIN portal_login_counts c USING(name)
            ORDER BY s.last DESC,s.name LIMIT 16 OFFSET ?""",(page*15,)).fetchall()
        lines=['Сайт · Последний вход (МСК) · число входов']
        for name,last,n in rows[:15]:
            stamp=time.strftime('%d.%m.%y %H:%M',time.gmtime(last+10800))
            lines.append(f"{clean(name,64)} · {stamp} · {n or '—'}")
        if not rows:
            lines.append('Нет записей')
        lines.append('Число входов по аккаунту считается с обновления бота.')
        nav[0][1]=('↻ Обновить',action)
        steps=[]
        if page: steps.append(('← Назад',f'web:{page-1}'))
        if len(rows)>15: steps.append(('Далее →',f'web:{page+1}'))
        if steps: nav.insert(0,steps)
    return '\n'.join(lines),nav
