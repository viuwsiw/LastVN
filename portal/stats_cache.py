"""Short-lived portal totals only. PostgreSQL remains authoritative."""
import json
import socket
import time

SOCKET = '/var/lib/lastvn-redis/stats.sock'
TTL = 5
_retry = 0.0


def command(*args):
    wire = b'*%d\r\n' % len(args) + b''.join(
        b'$%d\r\n' % len(a) + a + b'\r\n' for a in args)
    with socket.socket(socket.AF_UNIX) as sock:
        end = time.monotonic() + 0.015
        sock.settimeout(.015)
        sock.connect(SOCKET)
        sock.sendall(wire)
        data = bytearray()
        while len(data) < 4096:
            sock.settimeout(max(0, end-time.monotonic()))
            part = sock.recv(4096-len(data))
            if not part:
                break
            data.extend(part)
            if data == b'$-1\r\n' or data == b'+OK\r\n':
                return None
            if data[:1] != b'$':
                break
            header, sep, body = data.partition(b'\r\n')
            if sep:
                size = int(header[1:])
                if not 0 <= size <= 3500:
                    break
                if len(body) == size+2 and body.endswith(b'\r\n'):
                    return bytes(body[:-2])
    raise ValueError('bad cache response')


def valid(value, today):
    def fields(row, names):
        return (type(row) is dict and row.keys() == names and
                all(type(x) is int and 0 <= x < 2**63 for x in row.values()))
    if type(value) is not dict:
        return False
    totals = {k:v for k,v in value.items() if k != 'days'}
    days = value.get('days')
    return (fields(totals, {'total','accounts','active','logins'}) and
            type(days) is list and len(days) == 7 and
            all(fields(r, {'day','visits','browsers','logins'}) and r['day'] == today-6+i
                for i,r in enumerate(days)))


def read_totals(db):
    now = int(time.time())
    today = (now+10800)//86400
    row = db.execute("""
        SELECT coalesce(sum(visits),0), coalesce(sum(logins),0),
               (SELECT count(*) FROM portal_signed JOIN users USING(name)),
               (SELECT count(*) FROM portal_presence WHERE last>?),
               json_agg(json_build_array(day,browsers,visits,logins))
                   FILTER (WHERE day BETWEEN ? AND ?)
          FROM portal_days
    """, (now-300,today-6,today)).fetchone()
    recent = {d:dict(day=d,browsers=b,visits=v,logins=l) for d,b,v,l in (row[4] or [])}
    return dict(total=row[0],logins=row[1],accounts=row[2],active=row[3],
                days=[recent.get(d,dict(day=d,browsers=0,visits=0,logins=0))
                      for d in range(today-6,today+1)])


def summary(db, today, fetch):
    global _retry
    if getattr(db,'stack',None):
        return fetch(db)
    if time.monotonic() < _retry:
        return read_totals(db)
    key = b'lastvn:stats:v1:%d' % today
    try:
        raw = command(b'GET', key)
        if raw is not None:
            timestamp,value = json.loads(raw)
            if (type(timestamp) is int and 0 <= time.time_ns()-timestamp < TTL*10**9
                    and valid(value,today)):
                return value
    except (ValueError,TypeError,OSError,RecursionError):
        _retry = time.monotonic()+2
        return read_totals(db)
    timestamp = time.time_ns()
    value = read_totals(db)
    if valid(value,today):
        try:
            raw = json.dumps([timestamp,value],separators=(',',':')).encode()
            command(b'SET',key,raw,b'EX',str(TTL).encode(),b'NX')
        except (ValueError,OSError):
            _retry = time.monotonic()+2
    return value
