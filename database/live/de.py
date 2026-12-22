"""LastVN DE. Dedicated account database and a read-only-from-VPN shadow."""
import fcntl,hashlib,json,os,secrets,shutil,sqlite3,subprocess as sp,sys,tempfile,time
from pathlib import Path
from contextlib import closing
HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE.parent),'/opt/lastvn-shop-pg/vendor']
import transfer,migrate
from transfer import need
import psycopg
BASE=Path('/opt/lastvn-pg-live')
STATE=Path('/etc/lastvn-accounts')
BACK=Path('/root/lastvn-accounts-backup')
APP=Path('/opt/lastvn-portal')
DB=Path('/var/lib/lastvn-portal/accounts.db')
HBA=Path('/opt/lastvn-shop-pg/pg_hba.conf')
UNIT=Path('/etc/systemd/system')
DROP=UNIT/'lastvn-portal.service.d/98-accounts.conf'
EXEC=['docker','exec','-i','-u','postgres','lastvn-unified17-db-1']
NAME='lastvn_accounts'
SOCKET='/var/lib/lastvn-shop-socket'
TIMER='lastvn-vpn-shadow'
TABLES=('subscriptions','limits','traffic')
def run(*cmd,data=None):
    return sp.check_output(cmd,input=data,timeout=100).decode().strip()

def sql(query,db=NAME):
    try:
        return sp.check_output([*EXEC,'psql','-XqAt','-v','ON_ERROR_STOP=1','-d',db],
            input=query.encode(),stderr=sp.PIPE,timeout=90).decode().strip()
    except sp.CalledProcessError:
        raise RuntimeError('PG_ADMIN_FAILED') from None

def put(path,body,mode=0o600):
    path.parent.mkdir(exist_ok=True,parents=True)
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as out:
        out.write(body.encode() if isinstance(body,str) else body)
        os.fchmod(out.fileno(),mode)
    os.replace(out.name,path)

def pg():
    return psycopg.connect(host=SOCKET,dbname=NAME,user='account_app',connect_timeout=4,
        password=(STATE/'accounts.pg').read_text(),autocommit=True)

def source():
    # Keep mutable shop and account tables out of the VPN snapshot.
    inputs=[Path(p) for p in ('/etc/lastos-limits.json','/etc/lastos-revoked.json','/usr/local/etc/xray/lastvn.tokens')]
    def versions():
        return [hashlib.sha256(p.read_bytes()).digest() if p.exists() else None for p in inputs]
    before=versions()
    data=migrate.snapshot(Path('/'),vpn_only=True)
    need(versions()==before,'POLICY_CHANGING')
    need(data['subscriptions'] and data['limits'],'EMPTY_VPN_SOURCE')
    return data

def shadow():
    data=source()
    statements=['BEGIN;', "SET LOCAL lock_timeout='2s';","SELECT pg_advisory_xact_lock(917441);"]
    for table,cols,stage in migrate.staged(data):
        if table not in ('identities',*TABLES):continue
        statements.append(stage)
        if table=='identities':
            statements.append('INSERT INTO lastvn.identities SELECT * FROM tmp_identities ON CONFLICT DO NOTHING;')
            continue
        statements.append(f"""DELETE FROM lastvn.{table} p WHERE NOT EXISTS
            (SELECT FROM tmp_{table} t WHERE p.name=t.name AND ROW(p.*) IS NOT DISTINCT FROM ROW(t.*));
            INSERT INTO lastvn.{table}({cols}) SELECT * FROM tmp_{table} ON CONFLICT(name) DO NOTHING;
            DO $$ BEGIN IF EXISTS ((SELECT * FROM lastvn.{table} EXCEPT ALL SELECT * FROM tmp_{table})
              UNION ALL (SELECT * FROM tmp_{table} EXCEPT ALL SELECT * FROM lastvn.{table}))
              THEN RAISE EXCEPTION 'shadow mismatch'; END IF; END $$;""")
    statements.append('DELETE FROM lastvn.identities WHERE name NOT IN (SELECT name FROM tmp_identities);')
    statements.append('UPDATE lastvn.shadow_status SET checked=clock_timestamp(); COMMIT;')
    sql('\n'.join(statements))
    print('VPN_SHADOW_OK',*(f'{t}={len(data[t])}' for t in TABLES),'VPN_WRITERS_UNCHANGED')

def provision():
    need((Path('/opt/lastvn-shop-pg/enabled')).exists(),'SHOP_NOT_LIVE')
    need(not STATE.exists() and not BASE.exists() and not BACK.exists() and not DROP.exists(),'ALREADY_PROVISIONED')
    need(not (APP/'pg_accounts.py').exists(),'CUSTOM_ADAPTER')
    need(not sql("SELECT 1 FROM pg_roles WHERE rolname='account_app'; SELECT 1 FROM pg_database WHERE datname='lastvn_accounts';",'lastvn'),'DATABASE_EXISTS')
    previous=HBA.read_text()
    need(previous.splitlines()==['local all postgres peer','local lastvn_shop shop_app scram-sha-256','local all all reject'],'UNKNOWN_HBA')
    need(sql('SHOW hba_file;','lastvn')=='/etc/shop-hba.conf','UNEXPECTED_HBA')
    need(shutil.disk_usage('/root').free>DB.stat().st_size*3+256*1024**2,'LOW_DISK')
    source()
    STATE.mkdir(mode=0o700)
    BASE.mkdir(mode=0o700)
    for name in ('de.py','transfer.py','pg_accounts.py','accounts.sql','migrate.py','schema.sql'):
        src=HERE/name if (HERE/name).exists() else HERE.parent/name
        put(BASE/name,src.read_bytes())
    password=secrets.token_hex(32)
    put(STATE/'accounts.pg',password)
    put(STATE/'original-hba',previous)
    sql(f"CREATE ROLE account_app LOGIN CONNECTION LIMIT 8 PASSWORD '{password}';\nCREATE DATABASE {NAME} TEMPLATE template0;",'lastvn')
    schema=(BASE/'schema.sql').read_text()
    schema=schema[:schema.index('CREATE TABLE IF NOT EXISTS lastvn.accounts')]+'''
        CREATE VIEW lastvn.accounts AS SELECT * FROM portal.users;
        CREATE VIEW lastvn.telegram AS SELECT * FROM portal.telegram;
    '''+schema[schema.index('CREATE TABLE IF NOT EXISTS lastvn.subscriptions'):]
    sql("BEGIN; REVOKE ALL ON DATABASE lastvn_accounts FROM PUBLIC; REVOKE ALL ON SCHEMA public FROM PUBLIC;"+
        (BASE/'accounts.sql').read_text()+schema+"""
        CREATE TABLE lastvn.shadow_status(checked timestamptz);
        INSERT INTO lastvn.shadow_status VALUES(NULL);
        GRANT CONNECT ON DATABASE lastvn_accounts TO account_app;
        GRANT USAGE ON SCHEMA portal TO account_app;
        GRANT SELECT,INSERT,UPDATE,DELETE ON ALL TABLES IN SCHEMA portal TO account_app;
        GRANT USAGE ON ALL SEQUENCES IN SCHEMA portal TO account_app;
        ALTER ROLE account_app SET search_path=pg_catalog,portal;
        ALTER ROLE account_app SET statement_timeout='8s';
        ALTER ROLE account_app SET lock_timeout='4s';
        COMMIT;""")
    # File bind-mounted into Docker. Keep its inode and leave shop rule in place.
    try:
        HBA.write_text(previous.replace('local all all reject','local lastvn_accounts account_app scram-sha-256\nlocal all all reject'))
        need(sql('SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL;')=='0','HBA_ERROR')
        need(sql('SELECT pg_reload_conf();')=='t','HBA_RELOAD')
        time.sleep(1)
        with pg() as conn: conn.execute('SELECT name FROM users LIMIT 0')
    except BaseException:
        HBA.write_text(previous)
        sql('SELECT pg_reload_conf();')
        raise
    shadow()
    put(UNIT/(TIMER+'.service'),f"""[Unit]
After=docker.service
Description=Verify LastVN VPN snapshot in PostgreSQL
[Service]
Type=oneshot
Nice=10
UMask=0077
ExecStart=/usr/bin/python3 -IB {BASE}/de.py shadow
""",0o644)
    put(UNIT/(TIMER+'.timer'),'''[Unit]
Description=LastVN VPN snapshot
[Timer]
OnBootSec=45s
OnUnitActiveSec=60s
AccuracySec=5s
[Install]
WantedBy=timers.target
''',0o644)
    run('systemctl','daemon-reload')
    run('systemctl','enable','--now',TIMER+'.timer')

def patched():
    src=(APP/'portal.py').read_text()
    old="    db = sqlite3.connect(DATA/'accounts.db', timeout=10)"
    check="            with closing(sqlite3.connect(uri, uri=True, timeout=0.25)) as db:"
    init='def init():\n'
    for k in (old,check,init): need(src.count(k)==1,'UNKNOWN_PORTAL_VERSION')
    src=src.replace(old,"    from pg_accounts import AccountDB\n    return AccountDB()").replace("    db.row_factory = sqlite3.Row\n    return db\n","").replace(check,'            with closing(connect()) as db:')
    src=src[:src.index(init)]+'''def init():
    with closing(connect()) as db, db:
        db.execute("SELECT 1 FROM users LIMIT 0")
        db.execute("DELETE FROM sessions WHERE expires>?",(int(time.time())+900,))


'''+src[src.index('def catalog():'):]
    compile(src,'portal.py','exec')
    return src

def start():
    run('systemctl','daemon-reload')
    run('systemctl','start','lastvn-portal')
    for _ in range(18):
        time.sleep(1)
        try:
            run('systemctl','is-active','--quiet','lastvn-portal')
            body=run('curl','-q','-fsS','--noproxy','*','--max-time','3','--unix-socket',
                '/run/lastvn-portal/http.sock','-H','Origin: https://lastvn.ru','-H',
                'Content-Type: application/json','-d','{"op":"status","detail":"auth"}','http://localhost/account/')
            pid=run('systemctl','show','-p','MainPID','--value','lastvn-portal')
            if json.loads(body).get('auth') and Path('/run/lastvn-portal/shop-ready').read_text()==pid:return
        except (ValueError,OSError,sp.CalledProcessError):pass
    raise RuntimeError('PORTAL_NOT_READY')

def restore():
    put(APP/'portal.py',(BACK/'portal.py').read_bytes(),0o644)
    DROP.unlink(missing_ok=True)
    (APP/'pg_accounts.py').unlink(missing_ok=True)
    start()
    print('SQLITE_ACCOUNTS_RESTORED')

def rollback():
    need(DROP.exists() and (APP/'portal.py').read_text()==(BACK/'active.py').read_text(),'CHECK_ACTIVE_CODE')
    baseline=json.loads((BACK/'baseline').read_text())
    with pg() as conn: conn.execute('SELECT name FROM users LIMIT 0')
    run('systemctl','stop','lastvn-portal')
    try:
        with (BACK/f'{time.time_ns()}.dump').open('xb') as dump:
            sp.run([*EXEC,'pg_dump','-Fc',NAME],stdout=dump,check=True,timeout=120)
        with pg() as conn: transfer.copy(DB,conn,baseline)
    except BaseException:
        start()
        raise
    restore()

def switch():
    need(not BACK.exists() and not DROP.exists() and (STATE/'ready').exists(),'NOT_READY')
    need(sql("SELECT checked>now()-interval '3 minutes' FROM lastvn.shadow_status")=='t','SHADOW_STALE')
    src=patched()
    run('systemctl','is-active','--quiet','lastvn-portal')
    need(not sql("SELECT 1 FROM portal.users LIMIT 1"),'ACCOUNTS_EXIST')
    BACK.mkdir(mode=0o700)
    shutil.copyfile(APP/'portal.py',BACK/'portal.py')
    put(BACK/'active.py',src)
    run('systemctl','stop','lastvn-portal')
    try:
        with closing(sqlite3.connect(DB.as_uri()+'?mode=ro',uri=True)) as db,closing(sqlite3.connect(BACK/'accounts.db')) as copy:
            db.backup(copy)
            need(copy.execute('PRAGMA integrity_check').fetchall()==[('ok',)],'BACKUP_INVALID')
        with pg() as conn: baseline=transfer.copy(DB,conn)
        put(BACK/'baseline',json.dumps(baseline))
        sql("SELECT setval(pg_get_serial_sequence('portal.portal_visits','id'),greatest(coalesce(max(id),0),1),count(*)>0) FROM portal.portal_visits")
        put(APP/'pg_accounts.py',(BASE/'pg_accounts.py').read_bytes(),0o644)
        put(DROP,'[Service]\nLoadCredential=accounts.pg:/etc/lastvn-accounts/accounts.pg\n',0o644)
        put(APP/'portal.py',src,0o644)
    except BaseException:
        restore()
        raise
    try: start()
    except BaseException:
        rollback()
        raise
    print('ACCOUNTS_PG_ACTIVE',baseline['users'][1],'accounts',baseline['telegram'][1],'links')

def stage():
    patched()
    if not STATE.exists(): provision()
    need(not DROP.exists() and not BACK.exists(),'ALREADY_SWITCHED')
    with tempfile.TemporaryDirectory(dir='/root') as tmp:
        target=Path(tmp)/'snapshot.db'
        with closing(sqlite3.connect(DB.as_uri()+'?mode=ro',uri=True)) as db,closing(sqlite3.connect(target)) as dst: db.backup(dst)
        with pg() as conn:
            result=transfer.copy(target,conn,rehearsal=True)
            need(result['users'][1]>0,'EMPTY_PORTAL')
    put(STATE/'ready','verified')
    print('ACCOUNT_REHEARSAL_OK',result['users'][1],'accounts',result['telegram'][1],'links')

if __name__=='__main__':
    os.umask(0o077)
    need(os.geteuid()==0,'ROOT_ONLY')
    action=sys.argv[1]
    with open('/run/lock/lastvn-vpn-shadow.lock' if action=='shadow' else '/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        {'stage':stage,'switch':switch,'shadow':shadow,'rollback':rollback}[action]()
