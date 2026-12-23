"""Portal path measurements and separate, passive DE listener statistics.

No remote address is stored. Only explicitly shared browser results are retained.
All state is process-local, including test budgets, and expires on restart.
"""
from collections import defaultdict, deque
from pathlib import Path
import hashlib
import itertools
import ipaddress
import os
import re
import secrets
import statistics
import subprocess
import threading
import time

UPLOAD = 256 * 1024
DOWNLOAD = os.urandom(1024 * 1024)
PORTS = (2443, 19450, 19443, 3443, 3444, 3445, 3446, 3447, 3448)
ASN_PATH = Path(__file__).with_name('asn.mmdb')
try:
    import maxminddb
    asn_db = maxminddb.open_database(str(ASN_PATH)) if ASN_PATH.is_file() else None
except Exception:
    asn_db = None


def network(address):
    # This is the peer seen by our trusted proxy. It may be a VPN exit.
    try:
        ip = ipaddress.ip_address(address)
        ip = getattr(ip, 'ipv4_mapped', None) or ip
        if not ip.is_global or ip.is_multicast or not asn_db:
            return None
        record = asn_db.get(str(ip)) or {}
        number = int(record.get('autonomous_system_number', 0))
        if 0 < number < 2**32:
            return number
    except Exception:
        return None


def median(items):
    return round(statistics.median(items), 1) if items else None


def summarize(rows, previous):
    """ss -HtineO, one row per established socket. Compare the same socket only."""
    current, groups = {}, defaultdict(list)
    for line in itertools.islice(rows, 10001):
        if len(current)>=10000:
            raise ValueError("socket sample too large")
        fields = line.split(None, 4)
        if len(fields) != 5:
            continue
        _, _, local, peer, info = fields
        port = local.rsplit(':', 1)[-1]
        if not port.isdecimal() or int(port) not in PORTS:
            continue
        try:
            ip = ipaddress.ip_address(peer.rsplit(':', 1)[0].strip('[]'))
        except ValueError:
            continue
        ip = getattr(ip, 'ipv4_mapped', None) or ip
        if not ip.is_global or ip.is_multicast:
            continue
        cookie = re.search(r'\bsk:([\da-fA-F]+)\b', info)
        timing = re.search(r'\brtt:(\d+(?:\.\d+)?)/', info)
        if not cookie or not timing:
            continue
        def count(name):
            match = re.search(r'\b'+name+r':(\d+)\b', info)
            return int(match[1]) if match else 0
        key = (port, cookie[1])
        sent, retry = count('bytes_sent'), count('bytes_retrans')
        current[key] = (sent, retry)
        ds = dr = 0
        if key in previous:
            before, repeated = previous[key]
            if 0 <= retry - repeated <= sent - before:
                ds, dr = sent - before, retry - repeated
        item = (float(timing[1]), ds, dr, ip)
        groups['TCP '+port].append(item)
        number = network(str(ip))
        if number:
            groups['AS'+str(number)].append(item)
    result = []
    for group, items in groups.items():
        if group.startswith('AS') and len({i[3] for i in items}) < 3:
            continue
        sent = sum(i[1] for i in items)
        result.append(dict(group=group, sockets=len(items), rtt=median([i[0] for i in items]),
                           repeat=round(100*sum(i[2] for i in items)/sent, 2) if sent else None))
    return current, sorted(result, key=lambda x:-x['sockets'])[:16]


def sample():
    expression = '( '+' or '.join(f'sport = :{p}' for p in PORTS)+' )'
    with subprocess.Popen(['ss','-HtineO','state','established',expression],
                          stderr=subprocess.DEVNULL,stdout=subprocess.PIPE) as proc:
        timer = threading.Timer(3,proc.kill)
        timer.start()
        try:
            raw = proc.stdout.read(8*1024*1024+1)
            if len(raw)>8*1024*1024:
                proc.kill()
                raise ValueError('socket snapshot too large')
            if proc.wait():
                raise OSError('ss failed')
            return raw.decode().splitlines()
        finally:
            timer.cancel()


def observe():
    previous = {}
    while True:
        try:
            previous, groups = summarize(sample(), previous)
            with state:
                snapshots.append((int(time.time()), groups))
        except (OSError, ValueError, subprocess.SubprocessError):
            previous = {}
        with state:
            purge()
        time.sleep(30)


state = threading.Lock()
workers = threading.BoundedSemaphore(6)
tickets = {}
reports = deque(maxlen=512)
snapshots = deque(maxlen=120)


def purge():
    now = time.time()
    while reports and now - reports[0]['time'] >= 86400:
        reports.popleft()
    for key in list(tickets):
        if tickets[key]['until'] <= time.monotonic():
            del tickets[key]


def issue(sid, ip, lifetime=120):
    with state:
        purge()
        if len(tickets) >= 128:
            return None
        key = secrets.token_urlsafe(24)
        tickets[key] = dict(sid=sid, until=time.monotonic()+min(120, lifetime), asn=network(ip),
                            ping=64, up=32, down=8)
        return key


def consume(key, sid, mode, size):
    if mode not in ('ping','up','down') or size != (UPLOAD if mode=='up' else 0):
        return False
    with state:
        ticket = tickets.get(key)
        if not ticket or ticket['sid'] != sid or ticket['until'] <= time.monotonic() or not ticket[mode]:
            return False
        ticket[mode] -= 1
        return True


def transfer(handler, cookie):
    headers = handler.headers
    mode = headers.get('X-Measure','')
    size = headers.get('Content-Length','')
    if (headers.get('Origin') not in ('https://lastvn.ru','https://lastvn.ru:19443')
            or headers.get('Sec-Fetch-Site','same-origin') != 'same-origin'
            or headers.get_content_type() != 'application/octet-stream'
            or not cookie or not size.isdecimal() or len(size)>6):
        handler.send_error(403)
        return
    if not workers.acquire(False):
        handler.send_error(429)
        return
    try:
        if not consume(headers.get('X-Grant'), hashlib.sha256(cookie.encode()).hexdigest(),mode,int(size)):
            handler.send_error(403)
            return
        if len(handler.rfile.read(int(size))) != int(size):
            handler.send_error(400)
            return
        body = DOWNLOAD if mode=='down' else b'OK'
        handler.send_response(200)
        handler.send_header('Cache-Control','private, no-store, no-transform')
        handler.send_header('Content-Type','application/octet-stream')
        handler.send_header('Content-Length',str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)
    finally:
        workers.release()


def share(form, sid, name, check):
    values = {}
    for field in ('idle','jitter','up','down','upDelay','downDelay'):
        raw = form.get(field,'')
        check(bool(re.fullmatch(r'\d{1,5}(?:\.\d{1,3})?', raw)))
        value = float(raw)
        check(0 <= value <= 60000 and (value>0 or field=='jitter'))
        values[field] = value
    with state:
        purge()
        ticket = tickets.get(form.get('grant'))
        check(form.get('consent')=='yes' and ticket and ticket['sid']==sid
              and ticket['ping']<=53 and ticket['up']<32 and ticket['down']<8,
              'Запустите проверку повторно.')
        del tickets[form['grant']]
        reports.append(dict(values,name=name,time=int(time.time()),asn=ticket['asn']))
    return {'saved':True}


def report(name=None):
    with state:
        purge()
        rows = list(reversed(reports))
        history = list(snapshots)
    if name:
        return {'reports':[r for r in rows if r['name']==name][:5]}
    by_asn = defaultdict(dict)
    for row in rows:
        if row['asn']:
            by_asn[row['asn']].setdefault(row['name'],row)
    networks = [dict(asn=n, users=len(users), idle=median([x['idle'] for x in users.values()]),
                     rise=median([max(x['upDelay'],x['downDelay'])-x['idle'] for x in users.values()]))
                for n,users in by_asn.items() if len(users)>=3]
    stamp, groups = history[-1] if history else (0,[])
    if not 0 <= time.time()-stamp < 75:
        stamp, groups = 0, []
    metrics = []
    for item in groups:
        past = [v['rtt'] for t,values in history[:-1] if stamp-t<3600
                for v in values if v['group']==item['group']]
        metrics.append(dict(item, baseline=median(past) if len(past)>=5 else None))
    return dict(reports=rows[:12], networks=networks[:10], tcp=metrics,
                stamp=stamp, asnReady=asn_db is not None)


def bot_text():
    data = report()
    lines = ['Диагностика · DE · TCP', 'Порт или сеть · сокеты · RTT · повторы байтов']
    for row in data['tcp']:
        pct = '—' if row['repeat'] is None else str(row['repeat'])+'%'
        lines.append(f"{row['group']} · {row['sockets']} · {row['rtt']} мс · {pct}")
    if not data['tcp']:
        lines.append('Нет активных сокетов' if data['stamp'] else 'Нет свежего замера')
    lines.append('\nЗамеры пользователей за сутки · задержка без нагрузки / отдача / приём')
    for r in data['reports'][:8]:
        lines.append(f"{r['name']} · {r['idle']} / {r['upDelay']} / {r['downDelay']} мс")
    for n in data['networks']:
        lines.append(f"AS{n['asn']} · {n['users']} чел. · прирост {n['rise']} мс")
    if not data['reports']:
        lines.append('Нет переданных отчётов')
    if not data['asnReady']:
        lines.append('Нет локальной базы ASN')
    return '\n'.join(lines)


def account_text(name):
    rows = report(name)['reports']
    if not rows:
        return ''
    row = rows[0]
    stamp = time.strftime('%H:%M МСК',time.gmtime(row['time']+10800))
    return (f"\n\nЗамер до сайта · {stamp}\n"
            f"Без нагрузки {row['idle']} мс · разброс {row['jitter']} мс\n"
            f"↑ {row['up']} Мбит/с · {row['upDelay']} мс\n"
            f"↓ {row['down']} Мбит/с · {row['downDelay']} мс")
