"""Small transformations shared by repository and version-checked DE updates."""
import re,hashlib
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]

def ui(s):
    return (s.replace('Квота скачивания','Общая квота').replace('квоту скачивания','общую квоту')
        .replace('Квота</h2>','Общая квота</h2>').replace('скорость в Мбит/с','скорость в каждом направлении в Мбит/с')
        .replace('max(0, quota - used) if used is not None','max(0, quota - used - (item.get("uploaded") or 0)) if used is not None')
        .replace('int(used * 100 / quota)','int((used + (uploaded or 0)) * 100 / quota)')
        .replace('if used >= quota','if used + (uploaded or 0) >= quota')
        .replace('(quota - used) / GIB','(quota - used - (uploaded or 0)) / GIB')
        .replace('        # Clients add both directions. The download-only quota is in the announcement.\n','')
        .replace('download={used or 0}; total=0;', 'download={used or 0}; total={quota};'))

def block(s):
    return s[s.index('class Meter:'):s.index('async def serve():')]

SIZE=r'reader.read\(((?:65536|131072|262144)(?: if not self.rate or self.rate >= 37500000 else 65536)?)\)'
def digest(s):
    import ast
    normalized=re.sub(SIZE,'reader.read(N)',s)
    normalized=normalized.replace("getattr(self, 'next_send', 0.0)",'self.next_send')
    return hashlib.sha256(ast.unparse(ast.parse(normalized)).encode()).hexdigest()

def duplex(s):
    import usage_async
    s=usage_async.patch(s.encode()).decode()
    old=block(s)
    new=block((ROOT/'lastos-limits.py').read_text())
    if digest(old)==digest(new):return s
    if digest(old) not in {
        'cc5a3df337c4fc7d48bb7c15d48443a4c2f07e4daea1acc821b2909c75813bd5',
        '08e55e35b967b99590762c510bc1d3158e4967b233e9157e8e77d69f560b15bc',
        'd26a83946f409171472691ffb1ed95abc25bbe28319d046cd41d8698efd36edf',
    }:
        raise ValueError('CUSTOM_METER '+digest(old))
    for fn in ('upload','download'):
        size=re.search(SIZE,old.split('async def '+fn+'(')[1])[1]
        a,b=new.split('async def '+fn+'(')
        new=a+'async def '+fn+'('+b.replace('reader.read(131072)',f'reader.read({size})',1)
    orig=(ROOT/'lastos-limits.py').read_text()
    for fn,nextfn in [('saved_bytes','write'),('report','forget_deleted')]:
        start,end='def '+fn+'(','def '+nextfn+'('
        if start in s and end in s:
            s=s[:s.index(start)]+orig[orig.index(start):orig.index(end)]+s[s.index(end):]
    return s.replace(old,new)

def one(s,a,b):
    if s.count(a)!=1:raise ValueError('UNKNOWN_SOURCE '+a[:42])
    return s.replace(a,b)

def pg(name,s):
    header="import sys\nsys.path.insert(0,'/opt/lastvn-vpn/lib')\nimport vpn_store as vpn\n"
    if name in ('lastos-admin','lastos-limits'):
        import textwrap
        lines=s.splitlines(True)
        locks=[i for i,l in enumerate(lines) if 'fcntl.flock(lock, fcntl.LOCK_EX)' in l]
        if len(locks)!=(1 if name=='lastos-admin' else 2):raise ValueError('UNKNOWN_LOCKS')
        for i in reversed(locks):
            pad=' '*(len(lines[i])-len(lines[i].lstrip()))
            j=i+1
            while j<len(lines) and (lines[j].startswith(pad) or not lines[j].strip()):j+=1
            lines[i+1:j]=[pad+'with vpn.control():\n',textwrap.indent(''.join(lines[i+1:j]),'    ')]
        s=one(''.join(lines),'def main():',header+'def main():')
    if name=='lastos-admin':
        s=one(s,'def main():','def main():\n    os.environ["LASTVN_CONTROL_PARENT"]=str(os.getpid())')
    if name=='lastos-limits':
        s=one(s,'    arguments = sys.argv[1:]',"""    arguments = sys.argv[1:]
    if arguments and arguments[0] in ('block','unblock','enroll','forget-deleted'):
        if os.environ.get('LASTVN_CONTROL_PARENT') != str(os.getppid()):
            with open('/run/lock/lastos-admin.lock','a') as lock:
                fcntl.flock(lock,fcntl.LOCK_EX)
                with vpn.control():
                    return dispatch(arguments)
    return dispatch(arguments)


def dispatch(arguments):""")
        s=one(s,'        db.execute(UPLOAD_SCHEMA)\n        gateway =','        db.execute(UPLOAD_SCHEMA)\n        limits = vpn.boot(db)\n        gateway =')
        s=one(s,'    for meter in pending:\n        meter.saved',"""        db.executemany("INSERT OR REPLACE INTO vpn_outbox VALUES (?,?,?)",
                       [(m.name,m.used,m.uploaded) for m in pending])
    vpn.drain(db)
    for meter in pending:
        meter.saved""")
        s=one(s,'                self.db.execute("DELETE FROM usage WHERE nick = ?", (self.name,))','                self.db.execute("INSERT OR REPLACE INTO vpn_outbox VALUES (?,0,0)",(self.name,))\n                self.db.execute("DELETE FROM usage WHERE nick = ?", (self.name,))')
        s=one(s,'                await background.save(meter for _, meter, _ in listeners.values())','''                await background.save(meter for _, meter, _ in listeners.values())
                if db.execute("SELECT 1 FROM vpn_outbox LIMIT 1").fetchone():
                    async with lock:
                        job = asyncio.create_task(asyncio.to_thread(retry))
                        try:
                            await asyncio.shield(job)
                        except asyncio.CancelledError:
                            await job
                            raise''')
        s=one(s,'        async def persist():','''        def retry():
            from contextlib import closing
            with closing(open_db(db_path)) as local:
                vpn.drain(local)

        async def persist():''')
        s=one(s,'            loop.remove_signal_handler(signal.SIGTERM)','            vpn.drain(db)\n            loop.remove_signal_handler(signal.SIGTERM)')
    elif name=='lastos-subscriptions':
        s=one(s,'def account_for(token):',header+'def account_for(token):')
        s=one(s,'                return parts[0]\n    return None','                return parts[0] if vpn.active(parts[0],token) else None\n    return None')
        s=s[:s.index('def counters(nick):')]+'def counters(nick):\n    return vpn.counters(nick)\n\n\n'+s[s.index('def portal_links(notice):'):]
    elif name=='sync.py':
        s=s[:s.index('def export():')]+header+s[s.index('def export():'):]
        s=s[:s.index('    policy = json.loads')]+'''    policy,subs,counts=vpn.read_catalog()
    denied={n for n,(_,revoked) in subs.items() if revoked}
    result = {}
    for name,(token,revoked) in subs.items():
        if revoked or not token:continue
'''+s[s.index('        if not LOGIN.fullmatch'):]
        s=one(s,"        used,uploaded,quota,rate = api['counters'](name)",'''        used,uploaded=counts.get(name,(0,0))
        quota,rate=policy[name]['quota'],policy[name]['mbps']''')
    compile(s,name,'exec')
    return s
