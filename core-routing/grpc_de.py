"""DE only. Apply a streaming body policy to the single managed gRPC location."""
import base64
from collections import Counter
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import subprocess as sp
import sys
import tempfile
from urllib.parse import parse_qs, urlsplit

SITE = Path('/etc/nginx/conf.d/lastvn-ws.conf')
SETTINGS = Path('/etc/lastos-transports.json')
BACK = Path('/root/lastvn-grpc-body')
RULE = '        client_max_body_size 0;\n'


def rewrite(text, service):
    if not re.fullmatch(r'[A-Za-z0-9._-]+',service):
        raise ValueError('unknown service format')
    pattern = r'(?m)^    location \^~ /'+re.escape(service)+r'/ \{\n([^{}]+)^    \}'
    matches = list(re.finditer(pattern,text))
    if len(matches)!=1:
        raise ValueError('expected one managed gRPC location')
    match = matches[0]
    body = match[1]
    anchor = '        grpc_pass grpc://127.0.0.1:16202;\n'
    if body.count(anchor)!=1 or re.search(r'(?m)^\s*include\s',body):
        raise ValueError('review gRPC backend')
    if re.search(r'(?m)^\s*client_max_body_size\s+0\s*;',body):
        return text
    if 'client_max_body_size' in body:
        raise ValueError('explicit custom body limit')
    return text[:match.start(1)] + body.replace(anchor,anchor+RULE) + text[match.end(1):]


def audit(service):
    log = Path('/var/log/nginx/error.log')
    if log.is_file():
        with log.open('rb') as f:
            f.seek(max(0,log.stat().st_size-4*1024*1024))
            rows=[row for row in f if b'POST /'+service.encode()+b'/' in row]
        print('Recent logged gRPC errors: body_limit',sum(b'too large' in r for r in rows),
              'timeout',sum(b'timed out' in r for r in rows))
    modes=Counter()
    for path in Path('/var/www/lastvn/sub').glob('*'):
        if not re.fullmatch('[a-f0-9]{32}',path.name) or path.is_symlink() or not path.is_file():
            continue
        try:
            for link in base64.b64decode(path.read_bytes()).decode().splitlines():
                if link.startswith('vless://'):
                    q=parse_qs(urlsplit(link).query)
                    if q.get('type') in (['xhttp'],['splithttp']):
                        mode=q.get('mode',['auto'])[0]
                        modes[mode if mode in ('auto','stream-up','stream-one','packet-up') else 'other']+=1
        except (ValueError,OSError):
            modes['unreadable']+=1
    print('Stored XHTTP modes',dict(modes),'DE splits flag',Path('/etc/lastvn-de-splits').is_file())


def write(data):
    st=SITE.stat()
    with tempfile.NamedTemporaryFile(dir=SITE.parent,delete=False) as f:
        os.fchown(f.fileno(),st.st_uid,st.st_gid)
        os.fchmod(f.fileno(),stat.S_IMODE(st.st_mode))
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name,SITE)


def check():
    sp.run(['nginx','-t','-q'],check=True)
    sp.run(['systemctl','is-active','--quiet','nginx'],check=True)


def reload_site():
    check()
    sp.run(['systemctl','reload','nginx'],check=True)
    check()


def preflight():
    if not Path('/etc/lastvn-central-de').is_file() or SITE.is_symlink() or SITE.stat().st_uid:
        raise ValueError('unexpected host or site')
    check()
    old=SITE.read_bytes()
    effective=sp.check_output(['nginx','-T','-q'])
    if b'# configuration file '+os.fsencode(SITE)+b':\n'+old not in effective:
        raise ValueError('site not in active nginx configuration')
    return old


def main(action):
    old=preflight()
    if action=='rollback':
        if old!=(BACK/'after').read_bytes():
            raise ValueError('site changed, refusing stale rollback')
        new=(BACK/'before').read_bytes()
    else:
        service=json.loads(SETTINGS.read_text())['grpc']
        audit(service)
        new=rewrite(old.decode(),service).encode()
        if new==old:
            print('GRPC_BODY_ALREADY_SET')
            return
        if action=='check':
            print('GRPC_BODY_INHERITED')
            return
        if BACK.exists():
            if (BACK/'before').read_bytes()!=old or (BACK/'after').read_bytes()!=new:
                raise ValueError('existing backup differs')
        else:
            BACK.mkdir(mode=0o700)
            (BACK/'before').write_bytes(old)
            (BACK/'after').write_bytes(new)
            (BACK/'grpc_de.py').write_bytes(Path(__file__).read_bytes())
    if SITE.read_bytes()!=old:
        raise ValueError('site changed concurrently')
    try:
        write(new)
        reload_site()
    except BaseException:
        write(old)
        reload_site()
        raise
    print('GRPC_BODY_OK' if action=='apply' else 'GRPC_ROLLBACK_OK')


if __name__=='__main__':
    if len(sys.argv)!=2 or sys.argv[1] not in ('apply','check','rollback'):
        sys.exit('check | apply | rollback')
    os.umask(0o077)
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
        main(sys.argv[1])
