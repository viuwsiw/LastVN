"""Publish the static LastVN BIMI asset on DE. Never change DNS or SMTP."""
import fcntl
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'portal'))
from favicon_update import APP, NG, write

URL = 'https://lastvn.ru/bimi.svg'
SHA = '50f8f28d5f48c0ed5cb8d9cb75baf3d59cf40cbe24b76b0b2eb6acca2a1c0d8b'
ROUTE = '''    location = /bimi.svg {
        root /opt/lastvn-portal;
        types { image/svg+xml svg; }
        try_files /bimi.svg =404;
        add_header Cache-Control "public, max-age=3600";
        add_header X-Content-Type-Options nosniff;
    }
'''


def site(text):
    anchor = '    location = / {\n'
    if text.count(anchor)!=1 or 'server_name lastvn.ru;' not in text or 'try_files /index.html =404;' not in text:
        raise ValueError('UNKNOWN_PORTAL_LAYOUT')
    if '/bimi.svg' in text:
        if ROUTE not in text or text.count('/bimi.svg')!=2:
            raise ValueError('CUSTOM_BIMI_ROUTE')
        return text
    return text.replace(anchor,ROUTE+anchor)


def reload_nginx():
    subprocess.run(['nginx','-t','-q'],check=True)
    subprocess.run(['systemctl','reload','nginx'],check=True)


def verify(data):
    for attempt in range(3):
        result = subprocess.run(['curl','-q','-fsS','--noproxy','*','--max-time','8',
            '--max-filesize','32768','-w','\n%{http_code} %{content_type}',URL],capture_output=True)
        body,_,status = result.stdout.rpartition(b'\n')
        if result.returncode==0 and body==data and status.split(b';')[0]==b'200 image/svg+xml':
            print('BIMI_HTTPS_OK',URL)
            return
        if attempt<2:
            time.sleep(2)
    raise RuntimeError('BIMI_PUBLIC_HTTPS_CHECK_FAILED')


def install(data):
    if hashlib.sha256(data).hexdigest()!=SHA:
        raise ValueError('UNEXPECTED_LOGO')
    paths=[NG/n for n in ('lastvn-domain.conf','lastvn-domain-direct.conf') if (NG/n).exists()]
    logo=APP/'bimi.svg'
    if not paths or not APP.is_dir() or any(p.is_symlink() for p in [APP,logo,*paths]):
        raise ValueError('CHECK_DE_PATHS')
    old={p:p.read_bytes() if p.exists() else None for p in [logo,*paths]}
    if old[logo] not in (None,data):
        raise ValueError('CUSTOM_LOGO')
    desired={logo:data,**{p:site(old[p].decode()).encode() for p in paths}}
    changed=[]
    try:
        for path,body in desired.items():
            if body!=old[path]:
                write(path,body)
                changed.append(path)
        if any(p in changed for p in paths):
            reload_nginx()
        verify(data)
    except BaseException:
        for path in reversed(changed):
            if old[path] is None:
                path.unlink()
            else:
                write(path,old[path])
        if any(p in changed for p in paths):
            reload_nginx()
        raise


if __name__=='__main__':
    if os.geteuid() or not Path('/etc/lastvn-central-de').is_file():
        sys.exit('DE_ROOT_REQUIRED')
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        install(Path(__file__).with_name('bimi.svg').read_bytes())
