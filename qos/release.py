"""Smart QoS v1. Transactional upgrade for an already provisioned LastOS DE."""
import ast
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess as sp
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
HQ = Path('/opt/lastvn-hq/hq.py')
POLICY = Path('/etc/lastvn-hq.json')
BIN = Path('/usr/local/sbin/lastos-limits')
LIMITS = Path('/etc/lastos-limits.json')
READY = Path('/run/lastvn-hq/ready')
SOCKET = Path('/run/lastos-limits/control.sock')
STATE = Path('/root/lastvn-smart-v1')
FILES = (HQ, POLICY, BIN)
HQ_UNIT, METER = 'lastvn-hq', 'lastos-limits'
LEGACY_PAIR = 'weighted-pair-legacy'
KNOWN = {
    '40ceb40f4c90b681674d808f29fcff27e1abc56de65fcd1f2618c733c09f4a58': LEGACY_PAIR,
    'f68e5f7c16e8a5fe16e8cd20d2763050ca36362b75b595d5d8291197a8974839': 'standard',
    'e2272165f1857f947c7f98bacedc899ee2a96ecb90353daac6e4b746b938c973': 'weighted-pair',
    'ce20eaed9bf3d0eb5ac8c3ab8fcceb885cfad02f2d7f3a2dd184a24fd8b98c7c': 'weighted',
    '26d8ae1a5e7ccb5eb104cf370ad4171a80997779ee8eaa3027d7ebc60f3561fc': 'weighted-static',
    '7e4cd87acb140516eaf2a6473f39a5ae8a787f60d5f36ecee79f92bd86914241': 'static',
}


class Stop(RuntimeError):
    pass


def need(ok, code):
    if not ok:
        raise Stop(code)


def run(*args, timeout=12):
    return sp.check_output(args, timeout=timeout, text=True, stderr=sp.PIPE).strip()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    info = path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o6022
         and path.resolve() == path, 'UNSAFE_FILE_'+path.name)
    return path.read_bytes()


def write(path, data, info=None):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as t:
        temp = Path(t.name)
        try:
            t.write(data)
            t.flush()
            if info:
                os.fchown(t.fileno(),info.st_uid,info.st_gid)
                os.fchmod(t.fileno(),stat.S_IMODE(info.st_mode))
            os.fsync(t.fileno())
            t.close()
            os.replace(temp,path)
            fd = os.open(path.parent,os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            temp.unlink(missing_ok=True)


def meter_info(src):
    """Report fingerprints only. Never import or execute the installed meter."""
    import de_meter_audit as audit
    import patch
    cls, = [c for c in ast.parse(src).body if getattr(c,'name',None)=='Meter']
    print('METER_FORWARD',audit.identify(src))
    for name in ('download','upload','connection'):
        method, = [m for m in cls.body if getattr(m,'name',None)==name]
        text = re.sub(patch.SIZE,'reader.read(N)',patch.method_span(src,method))
        normal = ast.unparse(ast.parse('class C:\n'+text))
        print('METER_'+name.upper(),digest(text.encode())[:16],digest(normal.encode())[:16])


def meter_source(src, ref):
    """Patch the installed service locally. Retain its own PG hooks and CLI."""
    import de_meter_audit as audit
    import patch

    def once(text, key, replacement):
        need(text.count(key)==1, 'METER_LAYOUT')
        return text.replace(key,replacement,1)

    def cut(text, start, end):
        need(text.count(start)==1 and text.count(end)==1, 'METER_LAYOUT')
        return text[text.index(start):text.index(end)]

    need(audit.identify(src) in ('DUPLEX_STANDARD','FAST_PATH'), 'UNKNOWN_FORWARD')
    need('class RelayReader(' not in src and 'def immediate(' not in src, 'EXISTING_RELAY')
    for anchor in ('vpn.boot(db)','vpn.drain(','vpn_outbox','self.next_send = [0.0, 0.0]',
                   'self.locks = (asyncio.Lock(), asyncio.Lock())','GATEWAY_PORT = 16099'):
        need(anchor in src,'REQUIRE_DE_PG_DUPLEX')
    # Only known read wrappers are safe to short-circuit.
    readers = cut(src,'    async def download(self,','    async def forward(self,')
    expected = cut(ref,'    async def download(self,','    async def forward(self,')
    normalized = re.sub(patch.SIZE,'reader.read(N)',readers)
    legacy = digest(normalized.encode())
    wrapped = legacy=='c218f8db673ccd99c6d0a2928d273634ccbdecaa3c0a1f2cd85794aec81ff0c0'
    need(normalized==re.sub(patch.SIZE,'reader.read(N)',expected) or wrapped or
         legacy=='67396bcf415e5592e1dcca07b26e638ce3bcdcfd02e6fa8d5ac4bd175c2a439b',
         'CUSTOM_METER_READERS')

    def connection(code):
        cls, = [c for c in ast.parse(code).body if getattr(c,'name',None)=='Meter']
        method, = [m for m in cls.body if getattr(m,'name',None)=='connection']
        return patch.method_span(code,method)

    conn = connection(src)
    new_conn = connection(ref)
    # Match the original connection's control flow before replacing it.
    base = new_conn[:new_conn.index('            progress = [0]')]
    base += '            remote_reader, remote_writer = await asyncio.open_connection("127.0.0.1", GATEWAY_PORT)\n'
    base += '            progress = [0]\n'+new_conn[new_conn.index('            tasks = [\n'):]
    base = base[:base.index('            if isinstance(reader, RelayReader):')] + base[base.index('            for pipe in tasks:'):]
    need(ast.dump(ast.parse('class C:\n'+conn))==ast.dump(ast.parse('class C:\n'+base)) or
         digest(conn.encode())=='ed1700a6a44a09e5190c9144220d311a869d35210e7b36a66761e0082d9f3f49',
         'CUSTOM_CONNECTION')
    if wrapped:
        # Preserve the installed upload wrapper. Accelerate download only.
        new_conn = once(new_conn,'                reader.peer = (self, remote_writer, progress, task)\n','')
        print('LEGACY_UPLOAD_RETAINED',flush=True)
    updated = once(src,conn,new_conn)
    updated = once(updated,audit.method(src),audit.method(ref))
    helpers = cut(ref,'class RelayReader(','class Meter:')
    credit = cut(ref,'    def immediate(','    def cutoff(')
    updated = once(updated,'class Meter:',helpers+'class Meter:')
    updated = once(updated,'    def cutoff(',credit+'    def cutoff(')
    updated = once(updated,'listener = await asyncio.start_server(meter.connection, "127.0.0.1", settings["port"])',
                   'listener = await listen_meter(meter, settings["port"])')
    compile(updated,'lastos-limits','exec')
    # Self-test has an in-memory usage database but no PostgreSQL or outbox.
    # Substitute only its persistence function, never the deployed one.
    patch.verify(once(updated,cut(updated,'def flush_usage(','class UsageWriter:'),
                      cut(ref,'def flush_usage(','class UsageWriter:')))
    return updated


def policy(old):
    need(old.get('shared') is True and old.get('link')==25000 and old.get('pool')==24000
         and old.get('pir')==24000 and old.get('reserve')==1000
         and old.get('scheduler','reserved') in ('reserved','demand')
         and not old.get('priority_accounts'),'CUSTOM_POLICY')
    return dict(old,scheduler='smart',target_mbps=2000,cir=1,interval=1,flow_limit=32)


def ports():
    cfg = json.loads(LIMITS.read_bytes())
    rows = [v['port'] for v in cfg.values() if not v.get('blocked')]
    need(rows and len(set(rows))==len(rows) and all(type(p)==int and 16100<=p<17100 for p in rows),
         'BAD_ACTIVE_PORTS')
    return sorted(rows)


def probe(plan):
    # This subprocess runs with just lo. Check installed routing without
    # editing it or creating any live user sessions.
    import hq
    import metrics
    links = json.loads(run('ip','-j','link'))
    need(os.stat('/proc/1/ns/net').st_ino != os.stat('/proc/self/ns/net').st_ino and
         [dev['ifname'] for dev in links]==['lo'],'NAMESPACE_REQUIRED')
    run('ip','link','set','lo','up')
    hq.POLICY = plan
    (cfg,users),_ = hq.plan()
    need(users==ports(),'ACCOUNT_MAPPING')
    with tempfile.TemporaryDirectory() as work:
        hq.STATE = Path(work)
        try:
            old = hq.update(None,cfg,users)
            row = metrics.sample(hq.STATE,users,{},hq.tc,hq.leaf)
            hq.smart_tick(cfg,users,{},row)
            check_tree(users,True)
            hq.update(old,cfg,[])
        finally:
            hq.clear()


def check_tree(users,smart):
    rows = json.loads(run('tc','-j','class','show','dev','lo'))
    table = {r['handle']:r.get('options',r) for r in rows if r.get('kind',r.get('class'))=='htb'}
    need('ab00:1' in table, 'MISSING_POOL')
    for port in users:
        slot = port-16100
        for d in (0,1):
            values = table.get('ab00:%x'%(256+2*slot+d))
            need(values is not None, 'MISSING_DIRECTION')
            if smart:
                need(values.get('rate')==125000 and values.get('ceil')==3000000000,'WRONG_LEAF')
        if smart:
            parent = table.get('ab00:%x'%(8192+slot),{})
            need(250000<=parent.get('rate',0)<=250000000 and parent.get('ceil')==3000000000,
                 'WRONG_ACCOUNT')
    if smart:
        need(len(table)==1+3*len(users) and table['ab00:1']['rate']==3000000000,'TREE_SIZE')
        queues = json.loads(run('tc','-j','qdisc','show','dev','lo'))
        depths = [r.get('options',r).get('flow_limit') for r in queues if r['kind']=='fq']
        need(depths==[32]*(2*len(users)),'FQ_DEPTH')


def health(smart):
    for unit in (HQ_UNIT,METER,'xray','nginx'):
        need(run('systemctl','is-active',unit)=='active','INACTIVE_'+unit)
    need(SOCKET.is_socket() and READY.is_file() and (READY.parent/'owner').exists(),'NOT_READY')
    need(time.time()-READY.stat().st_mtime<20,'STALE_HQ')
    users = ports()
    if smart:
        metrics = READY.parent/'lastvn.prom'
        need(metrics.is_file() and time.time()-metrics.stat().st_mtime<15,'STALE_METRICS')
        need(metrics.read_text().count('lastvn_bytes{')==2*len(users),'METRICS_COVERAGE')
    lines = run('ss','-Hln4t').splitlines()
    opened = {int(l.split()[3][10:]) for l in lines if l.split()[3].startswith('127.0.0.1:')}
    need(set(users+[16099])<=opened, 'MISSING_LISTENERS')
    check_tree(users,smart)
    pids = tuple(run('systemctl','show',u,'-p','MainPID','--value') for u in (METER,HQ_UNIT))
    need(all(pid.isdecimal() and int(pid)>1 for pid in pids),'INVALID_PID')
    return pids


def wait_healthy(smart):
    until = time.monotonic()+35
    while True:
        try:
            return health(smart)
        except (OSError,Stop,sp.SubprocessError):
            if time.monotonic()>=until:
                raise
            time.sleep(1)


def hq_source(flavour):
    source = (HERE/'hq.py').read_bytes()
    metrics = (HERE/'metrics.py').read_bytes()
    governor = (HERE/'governor.py').read_bytes()
    installed = read(HQ.parent/'metrics.py')
    worker = HQ.parent/'governor.py'
    if flavour != LEGACY_PAIR:
        need(installed==metrics,'CUSTOM_metrics.py')
        need(read(worker)==governor,'CUSTOM_governor.py')
        return source

    # 4e8f351 installed only hq.py and metrics.py. performance.py could
    # later install the variant with connection sampling disabled.
    need(digest(installed) in {
        '00109728270a902cb0e28eb041088f7858b4e6d9b16ed2ebac601046c6bf5e52',
        'aa7d9362932b8c889ba526788dc9796aae91548142cfe087ee668a9f90c60721',
        'bad66db6fbaaec1faa7543fcfef0087f19282167747e9cf3c114c61014ebaa90',
        '61eb6f67d7b53cf80d86e955453dc248dbdfe4591c4c4c85577b982c43de7365',
        digest(metrics)},'CUSTOM_metrics.py')
    if worker.exists() or worker.is_symlink():
        need(read(worker)==governor,'CUSTOM_governor.py')
    # Keep both installed dependencies untouched for rollback. Bundle the
    # reviewed helpers into the one file already covered by the transaction.
    for line in (b'    from metrics import balance, sample\n', b'    from governor import Worker\n',
                 b'        from metrics import sample\n'):
        need(source.count(line)==1,'HQ_IMPORT_LAYOUT')
        source = source.replace(line,b'')
    link = b'from governor import connections\n'
    need(metrics.count(link)==1,'METRICS_IMPORT_LAYOUT')
    candidate = b'\n\n'.join((governor,metrics.replace(link,b''),source))
    compile(candidate,str(HQ),'exec')
    return candidate


def targets(queues):
    return FILES[:2] if queues else FILES


def preflight(queues=False):
    import pg_rollout
    for unit,path in ((HQ_UNIT,HQ),(METER,BIN)):
        need(str(path) in run('systemctl','show',unit,'-p','ExecStart','--value'),'UNEXPECTED_UNIT')
    health(False)
    pg_rollout.ready()
    old = [read(p) for p in targets(queues)]
    flavour = KNOWN.get(digest(old[0]))
    need(flavour,'UNKNOWN_HQ_'+digest(old[0])[:12])
    cfg = policy(json.loads(old[1]))
    new = [hq_source(flavour),(json.dumps(cfg,sort_keys=True)+'\n').encode()]
    if queues:
        print('QUEUES_ONLY LASTOS_UNCHANGED',flush=True)
    else:
        new.append(meter_source(old[2].decode(),(ROOT/'lastos-limits.py').read_text()).encode())
    with tempfile.TemporaryDirectory() as d:
        path = Path(d)/'policy.json'
        path.write_bytes(new[1])
        sp.run(['unshare','-n','/usr/bin/python3','-IB',str(Path(__file__).resolve()),
                '_probe',str(path)],check=True,timeout=65)
    print('DE_PREFLIGHT_OK',flavour,'-> equal, target 2000, shared 24000, accounts',len(ports()),flush=True)
    return old,new


def hashes(data):
    return [digest(b) for b in data]


def current(queues=False):
    return hashes(read(p) for p in targets(queues))


def save(meta,phase):
    obj = dict(meta,phase=phase)
    write(STATE/'manifest.json',json.dumps(obj,sort_keys=True).encode())
    meta.update(obj)


def manifest():
    path = STATE/'manifest.json'
    if not path.exists():
        return None
    data = json.loads(read(path))
    need(re.fullmatch(r'v1-[a-z0-9_]+',data['id']),'BAD_STATE')
    return data


def prepare(old,new,queues=False):
    folder = Path(tempfile.mkdtemp(prefix='v1-',dir=STATE))
    for p,b in zip(targets(queues),old,strict=True):
        write(folder/p.name,b)
    guard = folder/'guard.py'
    write(guard,Path(__file__).read_bytes())
    meta = dict(id=folder.name,before=hashes(old),after=hashes(new),queues=queues)
    run('systemd-run','--unit=lastvn-smart-'+folder.name,'--on-active=4min',
        '--timer-property=AccuracySec=1s','--collect','/usr/bin/python3','-IB',
        str(guard),'_guard',folder.name)
    save(meta,'pending')
    print('SMART_BACKUP',folder,'WATCHDOG_4MIN',flush=True)
    return meta


def swap(data,meta,smart):
    queues = meta.get('queues',False)
    wanted = meta['after' if smart else 'before']
    need(hashes(data)==wanted,'BACKUP_INTEGRITY')
    run('systemctl','stop',HQ_UNIT,timeout=95)
    roots = [r for r in json.loads(run('tc','-j','qdisc','show','dev','lo')) if r.get('root')]
    need(len(roots)==1 and roots[0]['kind']=='noqueue','ROOT_BUSY')
    for p,b,a,z in zip(targets(queues),data,meta['before'],meta['after'],strict=True):
        need(digest(read(p)) in (a,z),'FILE_DRIFT_'+p.name)
        write(p,b,p.stat())
    if not queues:
        run('systemctl','restart',METER,timeout=95)
    run('systemctl','start',HQ_UNIT,timeout=35)
    pids = wait_healthy(smart)
    need(current(queues)==wanted,'POST_SWAP_DRIFT')
    return pids


def restore(meta):
    queues = meta.get('queues',False)
    old = [read(STATE/meta['id']/p.name) for p in targets(queues)]
    need(all(x in (a,b) for x,a,b in zip(current(queues),meta['before'],meta['after'],strict=True)),
         'ROLLBACK_FILE_DRIFT')
    swap(old,meta,False)
    save(meta,'rolled_back')
    print('SMART_ROLLED_BACK',flush=True)


def verify_live(meta):
    import pg_rollout
    need(current(meta.get('queues',False))==meta['after'],'FILE_DRIFT')
    health(True)
    pg_rollout.ready()
    print('SMART_HEALTHY',len(ports()),'ACCOUNTS TARGET_2000 POOL_24000',flush=True)


def deploy(action,token=None):
    meta = manifest()
    phase = meta['phase'] if meta else 'not_installed'
    if action=='_guard':
        if phase=='pending' and token==meta['id']:
            restore(meta)
        return
    if action=='rollback':
        if phase in ('pending','active'):
            restore(meta)
        else:
            print('NO_SMART_CHANGE')
        return
    queues = action in ('check-queues','apply-queues')
    if phase=='active':
        installed = meta.get('queues',False)
        need(action=='status' or installed==queues,'DIFFERENT_MODE_ACTIVE')
        verify_live(meta)
        print('SMART_ACTIVE','QUEUES_ONLY' if installed else 'FULL')
        return
    need(phase!='pending','PENDING_USE_ROLLBACK')
    if action=='status':
        print('SMART_STATUS',phase)
        return
    old,new = preflight(queues)
    if action in ('check','check-queues'):
        return
    need(action in ('apply','apply-queues') and current(queues)==hashes(old),'PRE_APPLY_DRIFT')
    original_meter = health(False)[0] if queues else None
    meta = prepare(old,new,queues)
    try:
        pids = swap(new,meta,True)
        need(not queues or pids[0]==original_meter,'METER_PID_CHANGED')
        print('SMART_VERIFY_60S',flush=True)
        for _ in range(12):
            time.sleep(5)
            need(health(True)==pids,'SERVICE_RESTARTED')
        verify_live(meta)
        save(meta,'active')
    except BaseException:
        print('SMART_AUTO_ROLLBACK',flush=True)
        restore(meta)
        raise
    print('SMART_COMMITTED',flush=True)


def main(args):
    need(os.geteuid()==0 and Path('/etc/lastvn-central-de').is_file(),'DE_ROOT_REQUIRED')
    sys.path[:0] = [str(HERE),str(ROOT/'database/vpn')]
    if args==['meter-info']:
        return meter_info(read(BIN).decode())
    if len(args)==2 and args[0]=='_probe':
        return probe(Path(args[1]))
    need((len(args)==1 and args[0] in ('check','apply','check-queues','apply-queues','rollback','status')) or
         (len(args)==2 and args[0]=='_guard'),'usage: check[-queues] | apply[-queues] | status | rollback | meter-info')
    STATE.mkdir(mode=0o700,exist_ok=True)
    need(STATE.resolve()==STATE and STATE.stat().st_uid==0 and
         not STATE.stat().st_mode & 0o077,'INSECURE_BACKUP_DIR')
    with open('/run/lock/lastvn-smart.lock','a') as lock, open('/run/lock/lastos-admin.lock','a') as admin:
        for fd in (lock,admin):
            fcntl.flock(fd,fcntl.LOCK_EX)
        deploy(*args)


if __name__=='__main__':
    try:
        main(sys.argv[1:])
    except Stop as exc:
        sys.exit(str(exc))
    except sp.CalledProcessError as exc:
        sys.exit('FAILED '+str(exc.cmd[0])+' rc='+str(exc.returncode))
    except Exception as exc:
        sys.exit('SMART_STOPPED '+type(exc).__name__)
