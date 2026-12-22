"""DE only. Never copy a repository version over a customized production service."""
import contextlib,fcntl,hashlib,json,os,secrets,shutil,signal,sqlite3,subprocess as sp,sys,tempfile,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE.parents[1]/'qos'),str(HERE.parent/'live'),str(HERE.parent)]
import patch,upload
BIN=Path('/usr/local/sbin')
APP=Path('/opt/lastvn-portal')
BACK=Path('/root/lastvn-vpn-backups')
STATE=Path('/etc/lastvn-vpn')
LIB=Path('/opt/lastvn-vpn/lib')
DROP=Path('/etc/systemd/system/lastos-limits.service.d/98-vpn-pg.conf')
DB=Path('/var/lib/lastos-limits/usage.db')
FILES=[BIN/'lastos-limits',BIN/'lastos-subscriptions']
TARGETS={'duplex':FILES+[APP/f for f in ('manager.py','manager_service.py','telegram_bot.py')],
         'pg':FILES+[BIN/'lastos-admin',APP/'sync.py']}
UNITS={'duplex':['lastvn-subscription','lastvn-manager','lastvn-portal'],
       'pg':['lastvn-subscription','lastvn-data']}
TIMER='lastvn-vpn-shadow.timer'
GROUP='lastvn-pg-meter'
def need(ok,message):
    if not ok:raise RuntimeError(message)

def run(*cmd):
    return sp.check_output(cmd,timeout=120).decode().strip()

def system(*args):return run('systemctl',*args)

def put(path,data,mode=0o600):
    path.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as out:
        out.write(data if isinstance(data,bytes) else data.encode())
        if path.exists():
            st=path.stat()
            os.fchown(out.fileno(),st.st_uid,st.st_gid)
            mode=st.st_mode&0o777
        os.fchmod(out.fileno(),mode)
    os.replace(out.name,path)

def changes(kind):
    for path in TARGETS[kind]:
        need(not path.is_symlink() and path.stat().st_uid==0 and not path.stat().st_mode&0o022,'UNSAFE '+path.name)
        s=path.read_text()
        if kind=='duplex':
            new=patch.duplex(s) if path==FILES[0] else patch.ui(s)
            if path==FILES[1]:need('total={quota}' in new and 'used + (uploaded or 0)' in new,'CUSTOM_SUBSCRIPTION')
        else:
            need('def exhausted(self)' in FILES[0].read_text(),'APPLY_DUPLEX_FIRST')
            new=patch.pg(path.name,s)
        compile(new,path.name,'exec')
        yield path,s,new

def impacted():
    cfg=json.loads(Path('/etc/lastos-limits.json').read_text())
    with contextlib.closing(sqlite3.connect(DB.resolve().as_uri()+'?mode=ro',uri=True)) as db:
        db.execute('BEGIN')
        d,u=[dict(db.execute('SELECT nick,bytes FROM '+t)) for t in ('usage','usage_upload')]
    names=sorted(n for n,v in cfg.items() if not v.get('blocked') and d.get(n,0)<v.get('quota',0)<=d.get(n,0)+u.get(n,0))
    print('NEWLY_EXHAUSTED',len(names),*names)
    return names

def check():
    need(upload.ready(),'METER_NOT_READY')
    list(changes('duplex'))
    impacted()
    print('DUPLEX_CHECK_OK','ACCOUNTS_SWITCH_PRESENT' if Path('/etc/systemd/system/lastvn-portal.service.d/98-accounts.conf').exists() else 'ACCOUNTS_SWITCH_NEEDED')

def start(kind):
    system('daemon-reload')
    upload.restart()
    system('restart',*UNITS[kind])
    for _ in range(40):
        time.sleep(.5)
        if not (Path('/run/lastvn-subscription/http.sock').is_socket() and Path('/run/lastvn-portal/http.sock').is_socket()
                and Path('/run/lastvn-data/accounts.json').is_file() and upload.ready()):continue
        try:
            for unit in set(UNITS[kind]+['lastvn-portal','lastvn-data']):system('is-active','--quiet',unit)
            body=run('curl','-qfsS','--noproxy','*','--max-time','3','--unix-socket','/run/lastvn-portal/http.sock',
                '-H','Origin: https://lastvn.ru','-H','Content-Type: application/json','-d','{"op":"status","detail":"auth"}','http://localhost/account/')
            if json.loads(body).get('auth'):return
        except (ValueError,sp.CalledProcessError):pass
    raise RuntimeError('SERVICE_CHECK_FAILED')

def setup():
    import de,vpn_store as v
    need(de.DROP.exists() and 'return AccountDB()' in (APP/'portal.py').read_text(),'SWITCH_ACCOUNTS_FIRST')
    need(de.sql("SELECT count(*) FROM portal.users")!='0','EMPTY_USERS')
    need(not DROP.exists() and not (BACK/'pg').exists(),'PG_ALREADY_INSTALLED')
    system('is-active','--quiet',TIMER)
    need(shutil.which('setfacl'),'NEED_ACL_PACKAGE')
    need(not de.sql("SELECT 1 FROM pg_trigger WHERE tgname='stop_shadow'"),'PG_GUARD_EXISTS')
    roles=['vpn_control','vpn_meter','vpn_reader']
    old=de.HBA.read_text()
    acl='local lastvn_accounts '+','.join(roles)+' scram-sha-256'
    need(old.splitlines()[-1]=='local all all reject' and de.sql('SHOW hba_file;')=='/etc/shop-hba.conf','CUSTOM_HBA')
    if not STATE.exists():
        need(not de.sql("SELECT 1 FROM pg_roles WHERE rolname IN ('vpn_meter','vpn_control','vpn_reader')"),'CUSTOM_ROLES')
        STATE.mkdir(mode=0o700)
        put(STATE/'before.hba',old)
        creates=''
        for role in roles:
            pw=secrets.token_hex(32)
            put(STATE/(role+'.pg'),pw)
            slots=4 if role=='vpn_reader' else 2
            creates+=f"CREATE ROLE {role} LOGIN CONNECTION LIMIT {slots} PASSWORD '{pw}';\n"
        de.sql('BEGIN;'+creates+(HERE/'roles.sql').read_text()+'COMMIT;')
    if acl not in old.splitlines():
        need(old==(STATE/'before.hba').read_text(),'HBA_CHANGED')
        try:
            de.HBA.write_text(old.replace('local all all reject',acl+'\nlocal all all reject'))
            need(de.sql('SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL')=='0','HBA_ERROR')
            need(de.sql('SELECT pg_reload_conf()')=='t','RELOAD_ERROR')
            time.sleep(1)
        except BaseException:
            de.HBA.write_text(old)
            de.sql('SELECT pg_reload_conf()')
            raise
    if not (STATE/'group').exists():
        run('groupadd','--system',GROUP)
        put(STATE/'group',GROUP)
    run('setfacl','-m','g:'+GROUP+':--x',de.SOCKET)
    for p in (LIB.parent,LIB):
        p.mkdir(exist_ok=True)
        p.chmod(0o755)
    put(LIB/'vpn_store.py',(HERE/'vpn_store.py').read_bytes(),0o644)
    run('systemd-run','--quiet','--wait','--pipe','--collect','-p','DynamicUser=yes','-p','SupplementaryGroups='+GROUP,
        '-p','LoadCredential=vpn_meter.pg:'+str(STATE/'vpn_meter.pg'),'/usr/bin/python3','-IB','-c',
        f"import sys;sys.path.insert(0,'{LIB}');import vpn_store as v;db=v.connect('vpn_meter');assert v.policy(db);db.close()")
    with v.connect('vpn_control') as db:
        db.execute('SELECT pg_advisory_xact_lock(917441)')
        v.write_policy(db,*v.files())
        db.rollback()
    need(v.read_catalog()[:2]==v.files(),'POLICY_DIFF_WAIT_FOR_SHADOW')
    verify_users()
    put(STATE/'ready','ok')
    print('PG_VPN_STAGE_OK WRITERS_UNCHANGED')

def verify_users():
    import vpn_store as v
    cfg,subs=v.files()
    need(cfg and subs and all(not row.get('reset_usage') for row in cfg.values()),'UNSAFE_RESET')
    need(all(rev or n in cfg for n,(token,rev) in subs.items()),'UNMETERED_USER')

def cutover(b):
    import de,vpn_store as v
    verify_users()
    system('disable','--now',TIMER)
    system('stop',de.TIMER+'.service')
    system('stop','lastos-limits')
    need(system('show','lastos-limits','-p','Result','--value')=='success','METER_STOP_FAILED')
    with contextlib.closing(sqlite3.connect(DB.resolve().as_uri()+'?mode=ro',uri=True)) as db,contextlib.closing(sqlite3.connect(b/'usage.db')) as copy:
        db.backup(copy)
        need(copy.execute('PRAGMA integrity_check').fetchall()==[('ok',)],'CACHE_BACKUP_ERROR')
        if copy.execute("SELECT 1 FROM sqlite_schema WHERE name='vpn_outbox'").fetchone():
            need(not copy.execute('SELECT 1 FROM vpn_outbox').fetchone(),'PENDING_TRAFFIC')
    for f in ('etc/lastos-limits.json','etc/lastos-revoked.json','usr/local/etc/xray/lastvn.tokens'):
        path=Path('/')/f
        if path.is_file():put(b/path.name,path.read_bytes())
    de.shadow()
    cfg,subs,counts=v.read_catalog()
    need((cfg,subs)==v.files(),'FINAL_POLICY_DIFF')
    need(counts=={n:(d or 0,u or 0) for n,d,u in de.source()['traffic']},'FINAL_TRAFFIC_DIFF')
    schema=(HERE.parent/'schema.sql').read_text()
    de.sql('BEGIN;'+schema[schema.index('CREATE OR REPLACE VIEW lastvn.personal_limits'):]+(HERE/'guard.sql').read_text()+'COMMIT;')
    DROP.parent.mkdir(exist_ok=True,mode=0o755)
    put(DROP,f"""[Unit]
After=docker.service
[Service]
SupplementaryGroups={GROUP}
LoadCredential=vpn_meter.pg:{STATE}/vpn_meter.pg
""",0o644)

def rollback(kind):
    b=BACK/kind
    need(b.is_dir(),'NO_BACKUP')
    if kind=='duplex':need(not (BACK/'pg').exists(),'ROLLBACK_PG_FIRST')
    for path in TARGETS[kind]:
        need(path.read_bytes() in [(b/(path.name+suffix)).read_bytes() for suffix in ('.before','.after')],'LATER_CHANGE '+path.name)
    if kind=='pg':
        import de
        system('stop','lastos-limits')
        DROP.unlink(missing_ok=True)
        # Legacy counters were written atomically with every outbox row.
        # Keep a copy for diagnosis before retiring the retry queue.
        with sqlite3.connect(DB) as db:
            if db.execute("SELECT 1 FROM sqlite_schema WHERE name='vpn_outbox'").fetchone():
                put(b/'retired-outbox.json',json.dumps(db.execute('SELECT * FROM vpn_outbox').fetchall()))
                db.execute('DELETE FROM vpn_outbox')
    for path in TARGETS[kind]:put(path,(b/(path.name+'.before')).read_bytes())
    start(kind)
    if kind=='pg':
        de.sql('DROP TRIGGER IF EXISTS stop_shadow ON lastvn.shadow_status; DROP FUNCTION IF EXISTS lastvn.stop_shadow();')
        system('enable','--now',TIMER)
    b.rename(BACK/(kind+str(time.time_ns())))
    print('RESTORED',kind)

def apply(kind):
    b=BACK/kind
    need(not b.exists() and upload.ready(),'ALREADY_APPLIED_OR_NOT_READY')
    edits=list(changes(kind))
    if kind=='pg':
        import de
        need((STATE/'ready').exists() and de.DROP.exists() and not DROP.exists(),'RUN_STAGE_FIRST')
        system('is-active','--quiet',TIMER)
    else:
        need(not impacted() or sys.argv[2:]==['--accept-exhausted'],'REVIEW_NEWLY_EXHAUSTED')
    BACK.mkdir(exist_ok=True,mode=0o700)
    with tempfile.TemporaryDirectory(dir=BACK) as folder:
        tmp=Path(folder)
        for path,old,new in edits:
            put(tmp/(path.name+'.before'),old)
            put(tmp/(path.name+'.after'),new)
        if kind=='pg':
            with (tmp/'accounts.dump').open('xb') as dump:
                sp.run([*de.EXEC,'pg_dump','-Fc',de.NAME],stdout=dump,check=True,timeout=120)
        tmp.rename(b)
    try:
        if kind=='pg':cutover(b)
        for path,old,new in edits:
            need(path.read_text()==old,'CHANGED '+path.name)
            if old!=new:put(path,new)
        start(kind)
        if kind=='pg':status()
    except BaseException:
        rollback(kind)
        raise
    print('VPN_PG_ACTIVE' if kind=='pg' else 'DUPLEX_ACTIVE')

def status():
    import de,vpn_store as v
    need(de.DROP.exists() and DROP.exists() and upload.ready(),'PG_SERVICES_NOT_READY')
    need(de.sql("SELECT count(*) FROM pg_trigger WHERE tgname='stop_shadow' AND tgenabled='O'")=='1','SHADOW_NOT_GUARDED')
    cfg,subs,counts=v.read_catalog()
    need((cfg,subs)==v.files(),'VPN_POLICY_DRIFT')
    for unit in ('lastvn-portal','lastvn-data','lastvn-subscription','lastos-limits'):
        system('is-active','--quiet',unit)
    with contextlib.closing(sqlite3.connect(DB.resolve().as_uri()+'?mode=ro',uri=True)) as db:
        pending=db.execute('SELECT count(*) FROM vpn_outbox').fetchone()[0]
    print('VPN_PG_POLICY_MATCH',len(cfg),'limits',len(subs),'subscriptions',len(counts),'traffic','pending',pending)

def main():
    os.umask(0o077)
    need(os.geteuid()==0,'ROOT_ONLY')
    action=sys.argv[1]
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        for sig in (signal.SIGHUP,signal.SIGTERM):signal.signal(sig,upload.interrupted)
        if action=='check':check()
        elif action=='duplex':apply('duplex')
        elif action=='status':status()
        elif action=='accounts':
            import de
            if not de.DROP.exists():
                de.stage()
                de.switch()
            else:print('ACCOUNTS_SWITCH_PRESENT')
        elif action=='stage':
            list(changes('pg'))
            setup()
        elif action=='switch':apply('pg')
        elif action in ('rollback-pg','rollback-duplex'):rollback(action.split('-')[1])
        else:raise ValueError('check | duplex | accounts | stage | switch | status | rollback-pg | rollback-duplex')

if __name__=='__main__':main()
