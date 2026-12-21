"""One-time, reversible update for an existing LastVN DE embedded portal."""
import fcntl, hashlib, json, os, re, shutil, sqlite3, subprocess as sp, sys, tempfile, time
from pathlib import Path

APP=Path('/opt/lastvn-portal')
NG=Path('/etc/nginx/conf.d')
UNIT='lastvn-portal.service'
DROP=Path('/etc/systemd/system')/(UNIT+'.d')/'90-lastvn-shop.conf'
BACK=Path('/root/lastvn-shop-restore')
DB=Path('/var/lib/lastvn-portal/accounts.db')
HERE=Path(__file__).resolve().parent

def run(*args):
    return sp.check_output(args,timeout=100)

def write(path,data,mode=0o644):
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o755)
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        try:
            f.write(data)
            if path.exists():
                st=path.stat()
                os.fchown(f.fileno(),st.st_uid,st.st_gid)
                mode=st.st_mode&0o777
            os.fchmod(f.fileno(),mode)
            f.flush()
            os.fsync(f.fileno())
            os.replace(f.name,path)
        finally:
            Path(f.name).unlink(missing_ok=True)

def health():
    run('systemctl','is-active','--quiet',UNIT)
    result=run('curl','-q','-fsS','--max-time','5','--unix-socket','/run/lastvn-portal/http.sock',
               '-H','Origin: https://lastvn.ru','-H','Content-Type: application/json',
               '-d','{"op":"status","detail":"auth"}','http://localhost/account/')
    if json.loads(result).get('auth') is not True:
        raise RuntimeError('Portal auth unavailable')

def refresh():
    run('nginx','-t','-q')
    run('systemctl','daemon-reload')
    run('systemctl','restart',UNIT)
    for i in range(25):
        time.sleep(1)
        try:
            health()
            break
        except Exception:
            if i==24: raise
    run('systemctl','reload','nginx')

def restore():
    manifest=json.loads((BACK/'files.json').read_text())
    for i,name in enumerate(manifest):
        path=Path(name)
        src=BACK/str(i)
        if src.exists(): write(path,src.read_bytes())
        else: path.unlink(missing_ok=True)
    if (APP/'store').exists() and not any((APP/'store').iterdir()):
        (APP/'store').rmdir()
    refresh()
    BACK.rename(BACK.with_name('lastvn-shop-restored-'+str(time.time_ns())))
    print('SHOP_RESTORED')

def changes(phone):
    if not re.fullmatch(r'\+7[0-9]{10}',phone):
        raise SystemExit('Set LASTVN_SBP to +7 and ten digits')
    if DROP.exists() or (APP/'store').exists() or (APP/'shop.html').exists():
        raise SystemExit('Existing store detected')
    files={}
    for name,edits in EDITS.items():
        path=APP/name
        text=path.read_text()
        for old,new in edits:
            if text.count(old)!=1:
                raise SystemExit('VERSION_MISMATCH '+name)
            text=text.replace(old,new)
        if name.endswith('.py'): compile(text,name,'exec')
        files[path]=text.encode()
    for name,expected in HASHES.items():
        raw=(HERE/name).read_bytes()
        if hashlib.sha256(raw).hexdigest()!=expected: raise SystemExit('HASH_MISMATCH '+name)
        if name.endswith('.py'): compile(raw,name,'exec')
        if name!='shop.nginx':
            files[APP/name if name=='shop.html' else APP/'store'/name]=raw
    hosts=[NG/name for name in ('lastvn-domain.conf','lastvn-domain-direct.conf') if (NG/name).exists()]
    if not hosts: raise SystemExit('No lastvn.ru nginx site')
    for path in hosts:
        text=path.read_text()
        marker='    location = / {\n        root /opt/lastvn-portal;'
        if 'server_name lastvn.ru;' not in text or text.count(marker)!=1 or '/shop' in text:
            raise SystemExit('CUSTOM_NGINX '+path.name)
        files[path]=text.replace(marker,(HERE/'shop.nginx').read_text()+marker).encode()
    files[DROP]=f'[Service]\nEnvironment=LASTVN_SHOP_VERSION={VERSION}\nEnvironment=LASTVN_SBP={phone}\n'.encode()
    return files

def apply():
    if BACK.exists(): raise SystemExit('Backup exists, refusing overwrite')
    files=changes(os.environ.get('LASTVN_SBP',''))
    health()
    run('nginx','-t','-q')
    pid=int(run('systemctl','show','-p','MainPID','--value',UNIT))
    proc=Path('/proc')/str(pid)
    args=(proc/'cmdline').read_bytes().split(b'\0')
    if b'--public-only' in args or bytes(APP/'portal.py') not in args: raise SystemExit('Unsupported portal')
    for cred in ('bot.token','smtp.json'):
        if not (proc/'root/run/credentials'/UNIT/cred).is_file(): raise SystemExit('Missing '+cred)
    if not (APP/'delivery.py').is_file(): raise SystemExit('Missing delivery module')
    temp=Path(tempfile.mkdtemp(dir='/root',prefix='shop-backup-'))
    with sqlite3.connect(DB.as_uri()+'?mode=ro',uri=True) as src,sqlite3.connect(temp/'accounts.db') as dest:
        src.backup(dest)
    for i,path in enumerate(files):
        if path.is_symlink(): raise SystemExit('Unexpected symlink')
        if path.exists(): shutil.copy2(path,temp/str(i))
    (temp/'files.json').write_text(json.dumps(list(map(str,files))))
    shutil.copy2(__file__,temp/'deploy.py')
    temp.rename(BACK)
    try:
        for path,raw in files.items(): write(path,raw,0o600 if path==DROP else 0o644)
        refresh()
        with sqlite3.connect(DB.as_uri()+'?mode=ro',uri=True) as db:
            db.execute('SELECT oid FROM shop_receipts LIMIT 1')
    except BaseException:
        restore()
        raise
    print('SHOP_INSTALLED /shop /orders')

if __name__=='__main__':
    if os.geteuid()!=0: raise SystemExit('Root required')
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if sys.argv[1:]==['rollback']: restore()
        elif sys.argv[1:]==['apply']: apply()
        else: raise SystemExit('Use apply or rollback')
