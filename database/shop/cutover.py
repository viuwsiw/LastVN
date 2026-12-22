"""One-time DE storefront switch, after unified.py stage. Run as root under -IB."""
import fcntl, hashlib, json, os, secrets, shutil, sqlite3, subprocess as sp, sys, time
from contextlib import closing
from pathlib import Path

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import driver, transfer

ROOT=Path('/opt/lastvn-shop-pg')
BACK=Path('/root/lastvn-pg-shop-restore')
SOCK=Path('/var/lib/lastvn-shop-socket')
STORE=Path('/opt/lastvn-portal/store')
DB=Path('/var/lib/lastvn-portal/accounts.db')
SERVICE='lastvn-portal'
DROP=Path('/etc/systemd/system/lastvn-portal.service.d/95-store-postgres.conf')
FLAG=ROOT/'enabled'
PROJECT='lastvn-unified17'
BOX=PROJECT+'-db-1'
OLD={'__init__.py':'548de4ddfec4722a103389f20b5ae8606d1a587dd6e7a6c0bf99a40234e4bd04',
     'records.py':'c10e4b2a5a507aa261648ad49546162cd4ba787f7f16069072351883ef427db4'}
EXEC=['docker','exec','-i','-u','postgres',BOX]

def need(ok,message):
    if not ok: raise RuntimeError(message)

def run(*args,data=None,timeout=120):
    return sp.check_output(args,input=data,timeout=timeout).decode().strip()

def sql(text,db='lastvn'):
    return run(*EXEC,'psql','-XqAt','-v','ON_ERROR_STOP=1','-d',db,data=text.encode())

def inspect():
    box=json.loads(run('docker','inspect',BOX))[0]
    need(box['State']['Health']['Status']=='healthy' and box['HostConfig']['NetworkMode']=='none'
         and any(m.get('Name')==PROJECT+'_data' and m['Destination']=='/var/lib/postgresql/data'
                 for m in box['Mounts']),'UNEXPECTED_CONTAINER')
    return sql('SELECT system_identifier FROM pg_control_system();')

def status(enabled):
    run('systemctl','is-active','--quiet',SERVICE)
    pid=int(run('systemctl','show','-p','MainPID','--value',SERVICE))
    env=Path(f'/proc/{pid}/environ').read_bytes().split(b'\0')
    need((f'LASTVN_SHOP_SOCKET={SOCK}'.encode() in env)==enabled,'WRONG_BACKEND')
    need(any(x.startswith(b'LASTVN_SHOP_VERSION=') for x in env),'STORE_DISABLED')
    body=run('curl','-q','-fsS','--noproxy','*','--max-time','4','--unix-socket',
             '/run/lastvn-portal/http.sock','-H','Origin: https://lastvn.ru','-H',
             'Content-Type: application/json','-d','{"op":"status","detail":"auth"}','http://localhost/account/')
    need(json.loads(body).get('auth') is True,'AUTH_UNAVAILABLE')
    if enabled:
        need(Path('/run/lastvn-portal/shop-ready').read_text()==str(pid),'WORKER_OFFLINE')

def start(enabled):
    run('systemctl','daemon-reload')
    run('systemctl','start',SERVICE)
    for i in range(12):
        try:
            status(enabled)
            return
        except Exception:
            if i==11: raise
            time.sleep(1)

def connect():
    import psycopg
    return psycopg.connect(host=str(SOCK),user='shop_app',dbname='lastvn_shop',
        password=(BACK/'password').read_text(),connect_timeout=4,autocommit=True)

def install(source,dest):
    tmp=dest.with_name('.'+dest.name+'.pg-new')
    run('install','-m','644',source,tmp)
    tmp.replace(dest)

def restore():
    for name in OLD: install(BACK/name,STORE/name)
    (STORE/'pg.py').unlink(missing_ok=True)
    DROP.unlink(missing_ok=True)
    FLAG.unlink(missing_ok=True)
    start(False)
    print('SHOP_SQLITE_RESTORED')

def rollback():
    need(FLAG.exists() and DROP.exists(),'NO_ACTIVE_SWITCH')
    sys.path.insert(0,str(ROOT/'vendor'))
    need(inspect()==(BACK/'cluster').read_text(),'WRONG_CLUSTER')
    before=json.loads((BACK/'baseline').read_text())
    with connect() as pg:
        transfer.snapshot(pg)
    run('systemctl','stop',SERVICE)
    try:
        with (BACK/f'{time.time_ns()}.dump').open('xb') as dump:
            sp.run([*EXEC,'pg_dump','-Fc','lastvn_shop'],stdout=dump,check=True,timeout=120)
        with connect() as pg:
            result=transfer.move(DB,pg,before)
    except BaseException:
        start(True)
        raise
    print('RETURNED_ORDERS',result['shop_orders'][0])
    restore()

def prepare():
    status(False)
    need(not any(x.exists() for x in (ROOT,BACK,SOCK,DROP,STORE/'pg.py')),'EXISTING_DEPLOYMENT')
    for name,digest in OLD.items():
        need(hashlib.sha256((STORE/name).read_bytes()).hexdigest()==digest,'STORE_VERSION_MISMATCH')
    cluster=inspect()
    need(sql("SELECT datname FROM pg_database WHERE datname ~ '^lastvn_stage_[0-9a-f]+$'"),'NO_STAGE')
    need(not sql("SELECT 1 FROM pg_roles WHERE rolname='shop_app'; SELECT 1 FROM pg_database WHERE datname='lastvn_shop';"),'TARGET_EXISTS')
    with closing(sqlite3.connect(DB.as_uri()+'?mode=ro',uri=True)) as db:
        need(not transfer.snapshot(db)['shop_queue'][0],'PENDING_NOTIFICATIONS')
    need(shutil.disk_usage('/root').free>DB.stat().st_size*3+256*1024**2,'LOW_DISK_SPACE')
    vendor=HERE/'vendor'
    driver.install(vendor)
    BACK.mkdir(mode=0o700)
    (BACK/'cluster').write_text(cluster)
    for name in OLD: shutil.copyfile(STORE/name,BACK/name)
    run('install','-d','-m','755',ROOT)
    for name in ('driver.py','cutover.py','transfer.py','compose.yaml','pg_hba.conf','schema.sql'):
        install(HERE/name,ROOT/name)
    shutil.copytree(vendor,ROOT/'vendor')
    run('install','-d','-o','70','-g',SERVICE,'-m','750',SOCK)
    os.environ['SHOP_SOCKET']=str(SOCK)
    run('docker','compose','-p',PROJECT,'-f',ROOT/'compose.yaml','up','-d','--wait','--wait-timeout','90')
    need(inspect()==cluster,'WRONG_CLUSTER')
    password=secrets.token_hex(32)
    (BACK/'password').write_text(password)
    sql(f"CREATE ROLE shop_app LOGIN PASSWORD '{password}';\nCREATE DATABASE lastvn_shop;")
    sql((ROOT/'schema.sql').read_text(),'lastvn_shop')
    run('runuser','-u',SERVICE,'--','/usr/bin/python3','-IB','-c',f"""
import sys
sys.path.insert(0,'{ROOT}/vendor')
import psycopg
with psycopg.connect(host='{SOCK}',dbname='lastvn_shop',user='shop_app',password=sys.stdin.read(),connect_timeout=4) as db:
    db.execute('SELECT 1 FROM shop_orders')
""",data=password.encode())
    print('SOCKET_AND_ROLE_OK',flush=True)

def apply():
    prepare()
    try:
        run('systemctl','stop',SERVICE)
    except BaseException:
        run('systemctl','start',SERVICE)
        raise
    try:
        transfer.backup(DB,BACK/'accounts.db')
        with connect() as pg:
            baseline=transfer.move(DB,pg)
        need(not baseline['shop_queue'][0],'PENDING_NOTIFICATIONS')
        (BACK/'baseline').write_text(json.dumps(baseline))
        for table in ('shop_log','shop_queue'):
            sql(f"SELECT setval(pg_get_serial_sequence('portal.{table}','n'),greatest(coalesce(max(n),0),1),count(*)>0) FROM portal.{table};",'lastvn_shop')
        for name in (*OLD,'pg.py'):
            install(HERE.parents[1]/'portal/store'/name,STORE/name)
        DROP.parent.mkdir(exist_ok=True)
        DROP.write_text(f"""[Service]
Environment=PYTHONPATH={ROOT}/vendor
Environment=LASTVN_SHOP_SOCKET={SOCK}
LoadCredential=shop.pg:{BACK}/password
""")
        FLAG.touch()
    except BaseException:
        restore()
        raise
    try:
        start(True)
    except BaseException:
        rollback()
        raise
    print('SHOP_PG_ACTIVE',baseline['shop_orders'][0],'orders',baseline['shop_receipts'][0],'receipts')

if __name__=='__main__':
    os.umask(0o077)
    need(os.geteuid()==0,'ROOT_ONLY')
    with open('/run/lock/lastos-admin.lock','a') as lock,open('/run/lock/lastvn-stage.lock','a') as stage:
        for fd in (lock,stage): fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if sys.argv[1:]==['apply']: apply()
        elif sys.argv[1:]==['rollback']: rollback()
        else: sys.exit('apply | rollback')
