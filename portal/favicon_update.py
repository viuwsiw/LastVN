"""Install the LastVN tab icon on DE without replacing the running portal."""
import fcntl
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

APP = Path('/opt/lastvn-portal')
NG = Path('/etc/nginx/conf.d')
TAG = '<link rel="icon" href="/favicon.ico?v=1" sizes="16x16 32x32 48x48 64x64">'
ROUTE = """    location = /favicon.ico {
        root /opt/lastvn-portal;
        try_files /favicon.ico =404;
        default_type image/x-icon;
        add_header Cache-Control "public, max-age=86400";
    }
"""


def allow_icon(text):
    if "img-src 'self';" in text:
        return text
    if 'img-src ' in text or text.count("default-src 'none';") != 1:
        raise ValueError('Unexpected portal CSP')
    return text.replace("default-src 'none';", "default-src 'none'; img-src 'self';")


def page(text, home):
    if TAG not in text:
        if text.count('</title>') != 1 or 'rel="icon"' in text:
            raise ValueError('Unexpected portal title or icon')
        text = text.replace('</title>', '</title>\n' + TAG)
    return allow_icon(text) if home else text


def site(text):
    if 'server_name lastvn.ru;' not in text:
        raise ValueError('Unexpected virtual host')
    if 'location = /favicon.ico' in text and ROUTE not in text:
        raise ValueError('Custom favicon route')
    for url, name in [('/', 'index'), ('/policy', 'policy')]:
        pattern = r'(?m)^    location = ' + url + r' \{\n[^{}]*?^    \}\n'
        blocks = re.findall(pattern, text)
        if not blocks and name == 'policy' and 'location = /policy ' not in text:
            continue
        if (len(blocks) != 1 or 'root /opt/lastvn-portal;' not in blocks[0]
                or f'try_files /{name}.html =404;' not in blocks[0]):
            raise ValueError('Unexpected location ' + url)
        new = allow_icon(blocks[0])
        if name == 'index' and ROUTE not in text:
            new += ROUTE
        text = text.replace(blocks[0], new)
    return text


def write(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        try:
            f.write(data)
            if path.exists():
                st = path.stat()
                os.fchown(f.fileno(), st.st_uid, st.st_gid)
                os.fchmod(f.fileno(), st.st_mode & 0o777)
            else:
                os.fchmod(f.fileno(), 0o644)
            f.flush()
            os.replace(f.name, path)
        finally:
            Path(f.name).unlink(missing_ok=True)


def apply():
    icon = Path(__file__).with_name('favicon.ico').read_bytes()
    if hashlib.sha256(icon).hexdigest() != '86370405c908a1d15b32284481c818edee90f8018a895a7820cc38567d9620f4':
        raise ValueError('Unexpected icon')
    changes = {APP/'favicon.ico': icon}
    for name in ('index.html', 'policy.html'):
        p = APP/name
        changes[p] = page(p.read_text(), name == 'index.html').encode()
    sites = [NG/n for n in ('lastvn-domain.conf', 'lastvn-domain-direct.conf') if (NG/n).exists()]
    if not sites:
        raise ValueError('DE nginx site missing')
    for p in sites:
        changes[p] = site(p.read_text()).encode()
    if any(p.is_symlink() for p in changes):
        raise ValueError('Unexpected symlink')
    changes = {p:v for p,v in changes.items() if not p.exists() or p.read_bytes() != v}
    if changes:
        backup = Path(tempfile.mkdtemp(dir='/root', prefix='lastvn-favicon-'))
        print('BACKUP', backup)
        for p in changes:
            if p.exists():
                shutil.copy2(p, backup/p.name)
        done = []
        try:
            for p,v in changes.items():
                write(p, v)
                done.append(p)
            if any(p in changes for p in sites):
                subprocess.run(['nginx','-t','-q'], check=True)
                subprocess.run(['systemctl','reload','nginx'], check=True)
        except BaseException:
            for p in reversed(done):
                old = backup/p.name
                if old.exists():
                    write(p, old.read_bytes())
                else:
                    p.unlink()
            raise
    print('FAVICON_OK')


if __name__ == '__main__':
    if sys.argv[1:] != ['apply'] or os.geteuid() or not Path('/etc/lastvn-central-de').is_file():
        sys.exit('Run as root on DE with apply')
    with open('/run/lock/lastos-admin.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        apply()
