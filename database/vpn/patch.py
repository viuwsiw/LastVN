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

# Earlier installers inserted code between Meter and serve(). The old
# fingerprint includes that code. Never replace the entire region there.
DE_LEGACY='cb5c5964ab8aee6d3a6156df0dfcd1d5703663a4648c33354d28dbb2cdcdb704'

def method_span(source,method):
    return ''.join(source.splitlines(True)[method.lineno-1:method.end_lineno])

def legacy(old,new):
    import ast
    cls=ast.parse(old).body[0]
    methods={m.name:m for m in cls.body if isinstance(m,(ast.FunctionDef,ast.AsyncFunctionDef))}
    if cls.name!='Meter' or {'cutoff','exhausted','forward'} & methods.keys():
        raise ValueError('CUSTOM_METHODS')
    def part(name):
        return method_span(old,methods[name])
    def size(name):
        reads=[c for c in ast.walk(methods[name]) if isinstance(c,ast.Call)
               and ast.unparse(c.func)=='reader.read']
        if len(reads)!=1 or len(reads[0].args)!=1 or reads[0].keywords:
            raise ValueError('CUSTOM_READ '+name)
        arg=reads[0].args[0]
        if isinstance(arg,ast.Name) and arg.id=='size' and '_lv_pending' in part(name):
            call,=[n for n in ast.walk(methods[name]) if isinstance(n,ast.Call) and ast.unparse(n.func)=='_lv_read']
            arg=call.args[0]
        if isinstance(arg,ast.IfExp) and ast.unparse(arg.test)=='self.rate' and isinstance(arg.body,ast.Call):
            if ast.unparse(arg.body.func)=='min' and ast.unparse(arg.body.args[-1])=='max(256, int(self.rate * 0.002))':
                arg=arg.orelse
        sizes=(arg.body,arg.orelse) if isinstance(arg,ast.IfExp) else (arg,)
        if not all(isinstance(n,ast.Constant) and type(n.value)==int and 4096<=n.value<=262144 for n in sizes):
            raise ValueError('UNKNOWN_BUFFER '+name)
        if isinstance(arg,ast.IfExp) and any(isinstance(n,(ast.Call,ast.NamedExpr,ast.Await))
                                             for n in ast.walk(arg.test)):
            raise ValueError('CUSTOM_BUFFER_POLICY')
        return ast.unparse(arg)
    init,apply,conn=map(part,('__init__','apply','connection'))
    down,up=part('download'),part('upload')
    if not all(k in down for k in ('self.used +=','self.quota','self.rate','writer.write(')) or not all(
            k in up for k in ('self.uploaded +=','writer.write(','writer.write_eof()')):
        raise ValueError('CUSTOM_ACCOUNTING')
    # Preserve the original DB initialization, reset and TCP half-close logic.
    init2=one(init,'        self.apply(settings)','        self.locks = (asyncio.Lock(), asyncio.Lock())\n        self.apply(settings)')
    apply2=one(apply,'        self.policy_changed.set()', '''        self.policy_changed.set()
        self.policy_changed = asyncio.Event()
        self.next_send = [0.0, 0.0]''')
    apply2+='        if self.exhausted():\n            self.cutoff()\n'
    conn2=conn.replace('self.quota and self.used >= self.quota','self.exhausted()')
    if 'task = asyncio.current_task()' not in conn2 or 'self.exhausted()' not in conn2:
        raise ValueError('CUSTOM_OWNER')
    conn2=one(conn2,'            if tasks[0] not in done:', '''            if self.exhausted() or self.blocked:
                return
            if tasks[0] not in done:''')
    for name in ('download','upload'):
        call,=[n for n in ast.walk(methods['connection']) if isinstance(n,ast.Call) and
               ast.unparse(n.func)=='self.'+name]
        text=ast.get_source_segment(old,call)
        conn2=one(conn2,text,text[:-1]+', owner=task)')
    shared=new[new.index('    def exhausted('):new.index('    async def connection(')]
    shared=one(shared,'writer, progress, owner=None):','writer, progress=None, owner=None):')
    shared=one(shared,'clean = await self.forward(read, writer, progress, owner)',
               'clean = await self.forward(read, writer, progress if progress is not None else [0], owner)')
    shared=shared.replace('await reader.read(131072)','await reader.read('+size('download')+')',1)
    pos=shared.index('    async def upload(')
    read='await reader.read('+size('upload')+')'
    upload=one(shared[pos:],'await reader.read(131072)',read)
    if '_lv_domains' in up:
        if 'if self.name in _lv_domains.allowed:' not in up or '_lv_domains.count(self.name, chunk)' not in up:
            raise ValueError('CUSTOM_OBSERVER')
        upload=one(upload,'        async def read():\n            return '+read,'''        first_packet = True
        async def read():
            nonlocal first_packet
            chunk = '''+read+'''
            if first_packet and chunk:
                first_packet = False
                if self.name in _lv_domains.allowed:
                    _lv_domains.count(self.name, chunk)
            return chunk''')
    shared=shared[:pos]+upload
    for a,b in [(init,init2),(apply,apply2),(conn,conn2),(up,''),(down,shared)]:
        old=one(old,a,b)
    compile(old,'Meter','exec')
    return old

def verify(source):
    """Run the candidate class alone, with an in-memory DB and no real sockets."""
    import ast,asyncio,sqlite3
    from types import SimpleNamespace
    from contextlib import closing
    from unittest.mock import AsyncMock,patch
    tree=ast.parse(source)
    tree.body=[n for n in tree.body if isinstance(n,ast.ClassDef) and n.name in ('Meter','RelayReader')
               or isinstance(n,ast.FunctionDef) and n.name=='flush_usage']
    ns=dict(asyncio=asyncio,GATEWAY_PORT=0,_lv_domains=SimpleNamespace(allowed={}))
    exec(compile(tree,'meter-selfcheck','exec'),ns)
    class Stream:
        def __init__(self,n=0):
            self.left,self.sent,self.closed=n,0,False
        async def read(self,n):
            n=min(n,self.left)
            self.left-=n
            return bytes(n)
        def write(self,b):self.sent+=len(b)
        async def drain(self):pass
        def close(self):self.closed=True
        async def wait_closed(self):pass
        def write_eof(self):pass
    async def probe(db):
        for table in ('usage','usage_upload'):
            db.execute('CREATE TABLE '+table+'(nick TEXT PRIMARY KEY,bytes INTEGER)')
        meter=ns['Meter']('probe',dict(quota=0,mbps=2),db)
        clock=asyncio.get_running_loop().time
        start=clock()
        await asyncio.gather(*(meter.upload(Stream(12500),Stream(),[0]) for _ in range(2)))
        if meter.uploaded!=25000 or clock()-start<.09:raise ValueError('UPLOAD_PACING')
        meter.apply(dict(quota=25013,mbps=0))
        await meter.download(Stream(8),Stream())
        remote=Stream()
        with patch.object(asyncio,'open_connection',AsyncMock(return_value=(asyncio.StreamReader(),remote))):
            await asyncio.wait_for(meter.connection(Stream(100),Stream()),2)
        if remote.sent!=5 or not remote.closed or not meter.exhausted():raise ValueError('DUPLEX_CUTOFF')
        if not ns['Meter']('probe',dict(quota=25013,mbps=0),db).exhausted():raise ValueError('COUNTER_SAVE')
    with closing(sqlite3.connect(':memory:')) as db:asyncio.run(probe(db))
    print('METER_SELF_CHECK_OK')

def duplex(s):
    import usage_async
    s=usage_async.patch(s.encode()).decode()
    old=block(s)
    new=block((ROOT/'lastos-limits.py').read_text())
    if digest(old)==digest(new):return s
    if digest(old)==DE_LEGACY:
        updated=one(s,old,legacy(old,new))
        import ast
        reference=(ROOT/'lastos-limits.py').read_text()
        for name in ('saved_bytes','report'):
            fn=next((n for n in ast.parse(updated).body if isinstance(n,ast.FunctionDef) and n.name==name),None)
            if fn is None:continue
            ref=next(n for n in ast.parse(reference).body if isinstance(n,ast.FunctionDef) and n.name==name)
            updated=one(updated,method_span(updated,fn),method_span(reference,ref))
        verify(updated)
        return updated
    if digest(old) not in {
        '00d74dfb42099c7324d9fa81f506845926ac02354d429e36f5748d7f2dfc8020',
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
    # Legacy services keep their existing listener and connection semantics.
    # The relay reader is used only by the explicit listen_meter factory.
    if 'class RelayReader(' not in s and 'isinstance(reader, RelayReader)' in new:
        helpers = orig[orig.index('class RelayReader('):orig.index('class Meter:')]
        new = helpers + new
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
