"""Incremental DE release. Keep the PostgreSQL adapter and existing TLS settings."""
import fcntl
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
APP = Path('/opt/lastvn-portal')
SITES = [Path('/etc/nginx/conf.d')/name for name in ('lastvn-domain.conf','lastvn-domain-direct.conf')]
OLD = {'portal.py':'8f70d27a217ad50df40834c2d54421ce23a85560dbb600fb679dffef714a9add',
       'live_admin.py':'b80a099519f7b214ab10e0f6b726d375f9c7100ebf889ff62eb92ccb0c27d23a',
       'index.html':'d0ef30082377c5dcbc31e7a4ce77ca0d5973df6ff5c7fca8e313a038c0123f45'}
URL='https://download.db-ip.com/free/dbip-asn-lite-2026-12.mmdb.gz'
PIN='40a9148609ed5ac359333ef25ded3c15d96ec81f5a54379e2b656c35f56fb83f'


def digest(data):
    return hashlib.sha256(data).hexdigest() if data is not None else None


def read(path):
    if path.is_symlink():
        raise ValueError(str(path))
    return path.read_bytes() if path.exists() else None


def plan():
    result={}
    for name in (*OLD,'network_quality.py'):
        path=APP/name
        current, target=read(path), (HERE/name).read_bytes()
        prefix=b''
        if name=='portal.py':
            tag=b'def run(db,'
            prefix=current[:current.index(tag)]
            current=current[len(prefix):]
            target=target[target.index(tag):]
        if current==target:
            continue
        if digest(current)!=OLD.get(name):
            raise ValueError('VERSION_MISMATCH '+name)
        if name.endswith('.py'):
            compile(prefix+target,name,'exec')
        result[path]=prefix+target
    snippet=(HERE/'network-test.nginx').read_bytes()
    marker=b'    location = /account/ {'
    for path in SITES:
        src=read(path)
        if src is None or b'server_name lastvn.ru;' not in src or b'/run/lastvn-portal/http.sock' not in src:
            raise ValueError('SITE_MISMATCH '+str(path))
        if snippet in src:
            continue
        if b'/network-test/' in src or src.count(marker)!=1:
            raise ValueError('LOCATION_MISMATCH '+str(path))
        result[path]=src.replace(marker,snippet+marker)
    return result


def atomic(path,data):
    if data is None:
        path.unlink(missing_ok=True)
        return
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        tmp=Path(f.name)
        try:
            f.write(data)
            f.flush()
            if path.exists():
                st=path.stat()
                os.fchown(f.fileno(),st.st_uid,st.st_gid)
                os.fchmod(f.fileno(),st.st_mode & 0o777)
            else:
                os.fchmod(f.fileno(),0o644)
            os.replace(tmp,path)
        finally:
            tmp.unlink(missing_ok=True)


def activate():
    sp.run(['nginx','-t'],check=True)
    sp.run(['systemctl','restart','lastvn-portal'],check=True)
    sp.run(['systemctl','reload','nginx'],check=True)


def smoke():
    for _ in range(12):
        try:
            data=sp.check_output(['curl','-qfsS','--noproxy','*','--max-time','2',
                 '--unix-socket','/run/lastvn-portal/http.sock','-H','Origin: https://lastvn.ru',
                 '-H','Content-Type: application/json','-d','{"op":"me"}','http://localhost/account/'])
            if json.loads(data).get('screen')=='login':
                return
        except (sp.CalledProcessError,ValueError):
            pass
        time.sleep(1)
    raise RuntimeError('PORTAL_NOT_READY')


def restore(folder):
    manifest=json.loads((folder/'manifest.json').read_text())
    known=set(SITES)|{APP/name for name in (*OLD,'network_quality.py','asn.mmdb')}
    changes={}
    for filename,(before,after) in manifest.items():
        path=Path(filename)
        if path not in known or digest(read(path)) not in (before,after):
            raise ValueError('DRIFT '+filename)
        original=read(folder/path.name)
        if digest(original)!=before:
            raise ValueError('BAD_BACKUP '+filename)
        changes[path]=original
    for path,data in changes.items():
        atomic(path,data)
    activate()


def deploy(changes,folder):
    manifest={}
    for path,data in changes.items():
        old=read(path)
        if old is not None:
            (folder/path.name).write_bytes(old)
        manifest[str(path)]=[digest(old),digest(data)]
    (folder/'manifest.json').write_text(json.dumps(manifest))
    try:
        for path,data in changes.items():
            atomic(path,data)
        activate()
        smoke()
    except BaseException:
        restore(folder)
        raise


def main(args):
    if os.geteuid() or not Path('/etc/lastvn-central-de').is_file():
        raise SystemExit('DE_ROOT_REQUIRED')
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if len(args)==2 and args[0]=='rollback':
            folder=Path(args[1]).resolve()
            if folder.parent!=Path('/root') or not folder.name.startswith('lastvn-network-'):
                raise ValueError('BACKUP_PATH')
            restore(folder)
            return
        if args not in (['check'],['apply']):
            raise SystemExit('check | apply | rollback /root/lastvn-network-...')
        sp.run([sys.executable,'-IB',str(HERE/'build.py')],check=True)
        changes=plan()
        sp.run(['nginx','-t'],check=True)
        if not (APP/'maxminddb').is_dir():
            raise ValueError('MAXMINDDB_REQUIRED')
        if read(APP/'asn.mmdb') is None:
            raw=sp.check_output(['curl','-qfsSL','--proto','=https','--proto-redir','=https',
                                 '--max-time','60',URL])
            if digest(raw)!=PIN:
                raise ValueError('ASN_HASH')
            changes[APP/'asn.mmdb']=gzip.decompress(raw)
        print('CHECK_OK',*[p.name for p in changes])
        if args==['apply'] and changes:
            folder=Path(tempfile.mkdtemp(prefix='lastvn-network-',dir='/root'))
            print('BACKUP',folder,flush=True)
            deploy(changes,folder)
            print('NETWORK_APPLIED')


if __name__=='__main__':
    main(sys.argv[1:])
