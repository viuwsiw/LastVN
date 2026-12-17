"""Static-only portal update. Run as root on DE."""
import fcntl, hashlib, os, runpy, subprocess, sys, tempfile
from pathlib import Path

PAGE = Path('/opt/lastvn-portal/index.html')
BACKUP = Path('/root/lastvn-webfix-resend.html')
BASE = '075354ec85a272f6a27b16c80e7d688f91932955207fe97c6c8defe210c4d539'

BASES = {BASE, 'd73688d32303458301bf7fe31992b2258fe94f6f6622644abff17d63121c737b'}

def digest(data):
    return hashlib.sha256(data).hexdigest()

def verify(expected):
    for host in ('lastvn.ru', '92-243-74-67.sslip.io'):
        for port in (443, 19443):
            result = subprocess.check_output([
                'curl', '-q', '--noproxy', '*', '-fsS', '--max-time', '8',
                '--resolve', f'{host}:{port}:127.0.0.1', '-w', '%{http_code}',
                f'https://{host}:{port}/'])
            if host != 'lastvn.ru' and result.endswith(b'302'):
                redirect = subprocess.check_output(['curl','-q','--noproxy','*','-fsS','--max-time','8',
                    '--resolve',f'{host}:{port}:127.0.0.1','-o','/dev/null','-w','%{http_code} %{redirect_url}',
                    f'https://{host}:{port}/'])
                if redirect==b'302 https://lastvn.ru/':
                    continue
            if result != expected + b'200':
                raise RuntimeError(f'Unexpected response at {host}:{port}')
            print(host, port, 'OK')

def replace(data):
    info = PAGE.stat()
    with tempfile.NamedTemporaryFile(dir=PAGE.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fchown(f.fileno(), info.st_uid, info.st_gid)
            os.fchmod(f.fileno(), info.st_mode & 0o777)
            os.fsync(f.fileno())
            os.replace(tmp, PAGE)
        finally:
            tmp.unlink(missing_ok=True)

def install(undo):
    if PAGE.is_symlink():
        raise RuntimeError('Unexpected symlink')
    source = Path(__file__).parent
    runpy.run_path(str(source/'build.py'))
    new = (source/'index.html').read_bytes()
    old = PAGE.read_bytes()
    if undo:
        if old != new or digest(BACKUP.read_bytes()) not in BASES:
            raise RuntimeError('Version mismatch')
        replace(BACKUP.read_bytes())
        print('WEB_ROLLBACK_OK')
        return
    if old == new:
        verify(old)
        return
    if digest(old) not in BASES:
        raise RuntimeError('Unknown portal version, no changes')
    verify(old)
    if not BACKUP.exists():
        with BACKUP.open('xb') as f:
            f.write(old)
    if BACKUP.read_bytes() != old or PAGE.read_bytes() != old:
        raise RuntimeError('File changed, stopping')
    replace(new)
    try:
        verify(new)
    except BaseException:
        if PAGE.read_bytes() == new:
            replace(old)
            print('WEB_RESTORED')
        raise
    print('WEB_FIX_OK')

if __name__ == '__main__':
    if sys.argv[1:] not in (['apply'], ['rollback']):
        sys.exit('apply | rollback')
    os.umask(0o077)
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        install(sys.argv[1]=='rollback')
