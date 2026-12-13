"""Atomic file replacement and guarded restart for the DE portal only."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess as sp
import sys
import tempfile
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import geo_data

APP=Path('/opt/lastvn-portal')
BEFORE={'portal.py':'58c80f09821871a5891ffe29da19913beef1160fc79fbb3bad55035493bfa76a',
        'index.html':'5d31dce4636c2ac85205202742096b1feef2606e461606584ea9c04a6fcfaa1b'}
FILES=['portal.py','visits.py','auth_box.py','index.html','city.mmdb']
FILES+=['maxminddb/'+f.name for f in (HERE/'maxminddb').iterdir() if f.is_file()]


def sha(file):
    h=hashlib.sha256()
    with file.open('rb') as f:
        for chunk in iter(lambda:f.read(1<<20),b''):
            h.update(chunk)
    return h.hexdigest()


def replace(file,source):
    if file.is_symlink() or file.parent.is_symlink():
        raise ValueError('Unsafe destination')
    file.parent.mkdir(exist_ok=True)
    if file.parent!=APP:
        file.parent.chmod(0o755)
    with tempfile.NamedTemporaryFile(dir=file.parent,delete=False) as tmp:
        path=Path(tmp.name)
        try:
            with source.open('rb') as src:
                shutil.copyfileobj(src,tmp)
            tmp.flush()
            os.fchmod(tmp.fileno(),0o644)
            os.fsync(tmp.fileno())
            os.replace(path,file)
        finally:
            path.unlink(missing_ok=True)


def restart():
    sp.run(['systemctl','restart','lastvn-portal.service'],check=True,timeout=60)
    for _ in range(60):
        if sp.run(['systemctl','is-active','--quiet','lastvn-portal.service']).returncode==0 and Path('/run/lastvn-portal/http.sock').is_socket():
            return
        time.sleep(.5)
    raise RuntimeError('Portal not ready')


def verify():
    base=['curl','-q','-fsS','--noproxy','*','--max-time','10','--resolve','lastvn.ru:443:127.0.0.1']
    if sp.check_output(base+['https://lastvn.ru/'])!=(APP/'index.html').read_bytes():
        raise RuntimeError('Wrong website version')
    for op,key in [('auth_key','public'),('connection','ip'),('me','screen')]:
        result=json.loads(sp.check_output(base+['-H','Origin: https://lastvn.ru','-H','Content-Type: application/json',
            '-d',json.dumps({'op':op}),'https://lastvn.ru/account/']))
        if key not in result:
            raise RuntimeError('Portal API unavailable')
        print(op,'OK')


def restore(backup):
    for name in FILES:
        if (backup/name).is_file():
            replace(APP/name,backup/name)
        else:
            (APP/name).unlink(missing_ok=True)
    restart()


def apply(archive=None):
    runpy.run_path(str(HERE/'build.py'))
    if all((APP/n).is_file() and sha(APP/n)==sha(HERE/n) for n in ('portal.py','visits.py','auth_box.py','index.html')):
        verify()
        return
    for name,expected in BEFORE.items():
        if sha(APP/name)!=expected:
            sys.exit('UNEXPECTED_VERSION '+name+' no changes')
    if any((APP/n).is_symlink() or (APP/n).parent.is_symlink() for n in FILES):
        sys.exit('Unexpected link')
    import auth_box
    if not auth_box.issue('')['public']:
        sys.exit('Encryption unavailable')
    with tempfile.TemporaryDirectory() as tmp:
        city=geo_data.prepare(Path(tmp),archive)
        sources={n:city if n=='city.mmdb' else HERE/n for n in FILES}
        backup=Path(tempfile.mkdtemp(dir='/root',prefix='lastvn-secure-'))
        print('BACKUP',backup,flush=True)
        for name in FILES:
            if (APP/name).exists():
                (backup/name).parent.mkdir(exist_ok=True)
                shutil.copy2(APP/name,backup/name)
        (backup/'after.json').write_text(json.dumps({n:sha(s) for n,s in sources.items()}))
        try:
            for n in FILES:
                if n not in BEFORE:
                    replace(APP/n,sources[n])
            replace(APP/'portal.py',sources['portal.py'])
            restart()
            replace(APP/'index.html',sources['index.html'])
            verify()
        except BaseException:
            restore(backup)
            print('PORTAL_FILES_RESTORED')
            raise
        print('SECURE_PORTAL_OK')


if __name__=='__main__':
    if os.geteuid() or not Path('/etc/lastvn-central-de').is_file():
        sys.exit('DE root required')
    os.umask(0o077)
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if sys.argv[1:]==['apply']:
            apply()
        elif len(sys.argv)==3 and sys.argv[1]=='rollback':
            backup=Path(sys.argv[2]).resolve()
            if backup.parent!=Path('/root') or not backup.name.startswith('lastvn-secure-'):
                sys.exit('Invalid backup')
            after=json.loads((backup/'after.json').read_text())
            if set(after)!=set(FILES) or any(sha(APP/n)!=after[n] for n in FILES):
                sys.exit('Configuration changed, refusing stale rollback')
            restore(backup)
            print('SECURE_ROLLBACK_OK')
        else:
            sys.exit('apply | rollback BACKUP')
