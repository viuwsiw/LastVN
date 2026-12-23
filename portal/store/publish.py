"""Install the storefront on the DE portal. No DNS, tunnel or VPN database edits."""
import fcntl
import json
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
from store import member_patch as patch,VERSION
from store.member_build import storefront
from store.deploy import APP,NG,write,run,health,UNIT

BACK=Path('/root/lastvn-store-account-v1')
DB=['docker','exec','-i','-u','postgres','lastvn-unified17-db-1','psql',
    '-XqAt','-v','ON_ERROR_STOP=1','-U','postgres','-d','lastvn_shop']


def sql(statement):
    return sp.check_output(DB,input=statement.encode(),timeout=30).decode().strip()


def schema():
    return (HERE/'lab/schema.sql').read_text().replace('COMMIT;',
        (HERE/'member_orders.sql').read_text()+'\nCOMMIT;').replace('BEGIN;', "BEGIN; SET LOCAL lock_timeout='4s';")


def restored(files):
    """Only reuse the backup if rollback restored every file byte-for-byte."""
    manifest=json.loads((BACK/'files.json').read_text())
    if set(manifest)!=set(map(str,files)) or not (BACK/'shop.dump').stat().st_size:
        raise SystemExit('BACKUP_MISMATCH')
    for path in files:
        copy=manifest[str(path)]
        if copy is None:
            ok=not path.exists()
        else:
            ok=copy.isdigit() and path.read_bytes()==(BACK/copy).read_bytes()
        if not ok:
            raise SystemExit('RESTORE_MISMATCH '+path.name)


RESUME_CHECK="""SELECT
 (SELECT count(*) FROM information_schema.columns WHERE table_schema='portal'
  AND (table_name,column_name) IN (
    ('shop_members','id'),('shop_members','email'),('shop_members','vpn_name'),
    ('shop_members','telegram_id'),('shop_members','created_at'),
    ('shop_sessions','sid'),('shop_sessions','member'),('shop_sessions','expires'),
    ('shop_challenges','browser'),('shop_challenges','kind'),('shop_challenges','identity'),
    ('shop_challenges','proof'),('shop_challenges','telegram_id'),('shop_challenges','attempts'),
    ('shop_challenges','decision'),('shop_challenges','expires'),
    ('shop_plans','id'),('shop_plans','member'),('shop_plans','sku'),
    ('shop_plans','starts'),('shop_plans','ends'),('shop_plans','oid')))=22
 AND EXISTS(SELECT 1 FROM pg_trigger WHERE tgrelid='portal.shop_orders'::regclass
  AND tgname='shop_plan_change' AND tgfoid='portal.shop_plan_change()'::regprocedure
  AND tgenabled IN ('O','A'));"""


def prepare():
    if not Path('/opt/lastvn-shop-pg/enabled').exists():
        raise SystemExit('SHOP_PG_NOT_ENABLED')
    pid=int(run('systemctl','show','-p','MainPID','--value',UNIT))
    env=Path(f'/proc/{pid}/environ').read_bytes().split(b'\0')
    if not all(item in env for item in (b'LASTVN_SHOP_SOCKET=/var/lib/lastvn-shop-socket',
            ('LASTVN_SHOP_VERSION='+VERSION).encode())):
        raise SystemExit('SHOP_VERSION_OR_SOCKET_MISMATCH')
    expected='lastvn_shop|portal.shop_orders|'+('portal.shop_members' if BACK.exists() else '')
    if sql("SELECT current_database(),to_regclass('portal.shop_orders'),to_regclass('portal.shop_members')")!=expected:
        raise SystemExit('CHECK_EXISTING_SHOP_SCHEMA')
    for f in ('offer.txt','consent.txt','pg.py','records.py'):
        if (APP/'store'/f).read_bytes()!=(HERE/f).read_bytes():
            raise SystemExit('VERSION_MISMATCH '+f)
    health()
    files={APP/'shop.html':storefront().encode()}
    for name in ('member.py','member_bot.py','storefront.py'):
        path=APP/'store'/name
        if path.exists(): raise SystemExit('EXISTING_FILE '+name)
        files[path]=(HERE/name).read_bytes()
    for name,change in [('portal.py',patch.portal),('telegram_bot.py',patch.telegram),('store/__init__.py',patch.orders)]:
        path=APP/name
        files[path]=change(path.read_text()).encode()
    for path,body in files.items():
        if path.suffix=='.py': compile(body,str(path),'exec')
    hosts=[p for p in (NG/'lastvn-domain.conf',NG/'lastvn-domain-direct.conf') if p.exists()]
    if not hosts: raise SystemExit('MISSING_NGINX_HOST')
    for path in hosts:
        files[path]=patch.nginx(path.read_text()).encode()
    if BACK.exists():
        restored(files)
        if sql(RESUME_CHECK)!='t':
            raise SystemExit('INCOMPLETE_STORE_SCHEMA')
        print('RESTORED_FILES_SCHEMA_OK')
    return files


def refresh(live):
    run('nginx','-t','-q')
    run('systemctl','restart',UNIT)
    for i in range(25):
        time.sleep(1)
        try:
            health()
            if live:
                res=run('curl','-q','-fsS','--max-time','5','--unix-socket','/run/lastvn-portal/http.sock',
                         '-H','Origin: https://lastvn.ru','-H','Content-Type: application/json',
                         '-d','{"op":"store_member","action":"me"}','http://localhost/account/')
                if json.loads(res)!={'user':None}: raise ValueError('STORE_API')
            break
        except Exception:
            if i==24: raise
    run('systemctl','reload','nginx')


def rollback():
    for path,copy in json.loads((BACK/'files.json').read_text()).items():
        if copy:
            write(Path(path),(BACK/copy).read_bytes())
        else:
            Path(path).unlink(missing_ok=True)
    refresh(False)
    print('ROLLED_BACK, PostgreSQL records preserved')


def check_edge():
    for route,target in [('/',APP/'shop.html'),('/shop',APP/'shop.html'),('/vpn',APP/'index.html')]:
        page=run('curl','-q','-fsS','--noproxy','*','--max-time','12',
                 '--resolve','lastvn.ru:443:193.233.250.22','https://lastvn.ru'+route)
        if page!=target.read_bytes(): raise ValueError('RU_EDGE_MISMATCH '+route)
    result=run('curl','-q','-fsS','--noproxy','*','--max-time','12',
               '--resolve','lastvn.ru:443:193.233.250.22','-H','Origin: https://lastvn.ru',
               '-H','Content-Type: application/json','-d','{"op":"store_member","action":"me"}',
               'https://lastvn.ru/account/')
    if json.loads(result)!={'user':None}: raise ValueError('RU_STORE_API')


def wait_edge():
    # systemctl reload may return before the new workers accept connections.
    for attempt in range(6):
        try:
            check_edge()
            return
        except (ValueError,sp.CalledProcessError):
            if attempt==5:
                raise
            time.sleep(1)


def initialize(files):
    BACK.mkdir(mode=0o700)
    manifest={}
    for i,path in enumerate(files):
        manifest[str(path)]=str(i) if path.exists() else None
        if path.exists(): shutil.copy2(path,BACK/str(i))
    (BACK/'files.json').write_text(json.dumps(manifest))
    with (BACK/'shop.dump').open('xb') as dump:
        sp.run(DB[:6]+['pg_dump','-U','postgres','-Fc','lastvn_shop'],stdout=dump,check=True,timeout=180)
    if not (BACK/'shop.dump').stat().st_size:
        raise RuntimeError('Empty database backup')
    sql(schema())


def apply(files):
    if BACK.exists():
        restored(files)
        print('RESUME_KEEP_DATABASE')
    else:
        initialize(files)
    try:
        for path,body in files.items(): write(path,body)
        refresh(True)
        wait_edge()
    except BaseException:
        rollback()
        raise
    print('STORE_LIVE_RU_OK / /shop /vpn')


if __name__=='__main__':
    if os.geteuid()!=0 or sys.argv[1:] not in (['check'],['apply'],['rollback']):
        raise SystemExit('root: check | apply | rollback')
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if sys.argv[1]=='rollback':
            rollback()
        else:
            files=prepare()
            print('STORE_READY')
            if sys.argv[1]=='apply': apply(files)
