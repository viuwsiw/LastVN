"""DE: give nginx the dedicated IPv4:443, retaining HAProxy on VPN and loopback."""
import fcntl
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import dedicated_web as dedicated
from dedicated_web import WEB, VPN, front
import entry_fix

HA = front.domain.FRONT
NG = front.domain.NEW.with_name('lastvn-domain-direct.conf')
BACK = Path('/root/lastvn-native-443-v1')
BIND = f'    bind {VPN}:443\n    bind 127.0.0.1:443\n    bind [::]:443 v6only'
LISTEN = f'    listen {WEB}:443 ssl;'


def render_ha(source):
    base = front.domain.front((HERE/'front.cfg').read_text())
    for original in (base, front.render(base, front.LUA)):
        if source == dedicated.render(original):
            return original.replace('    bind [::]:443 v4v6', BIND)
    raise ValueError('Unknown HAProxy configuration')


def render_ng(source, internal):
    required = ('server_name lastvn.ru;', 'location = /account/ {',
                'location ^~ /sub/ {', 'set $portal_pair ', 'ssl_certificate ',
                '/run/lastvn-portal/http.sock', '/run/lastvn-subscription/http.sock')
    if (any(item not in source for item in required) or 'proxy_protocol' in source
            or len(re.findall(r'(?m)^\s*server\s*\{',source)) != 1
            or re.search(r'(?m)^\s*listen\s+(?:[^;\s]+:)?443\b',source)):
        raise ValueError('Unknown direct virtual host')
    match = re.search(r'(?m)^[ \t]*listen\s+(?:0[.]0[.]0[.]0:|\*:)?19443\s+ssl(?:\s+http2)?;', source)
    if not match:
        raise ValueError('Expected TLS listener 19443')
    line = LISTEN.replace(' ssl;', ' ssl http2;') if 'http2' in match[0] else LISTEN
    result = source[:match.start()] + line + '\n' + source[match.start():]
    callback = (HERE/'telegram_callback.conf').read_text()
    if '/auth/telegram/callback' in internal:
        if callback not in internal:
            raise ValueError('Custom Telegram callback')
        direct = callback.replace('$proxy_protocol_addr','$remote_addr')
        if '/auth/telegram/callback' not in result:
            anchor = '    location = /account/ {'
            if result.count(anchor) != 1:
                raise ValueError('Unexpected account location')
            result = result.replace(anchor,direct+anchor)
        elif direct not in result:
            raise ValueError('Custom direct callback')
    return result


def nginx_test():
    sp.run(['nginx','-t'],check=True,timeout=15)


def reload_ng(enabled):
    sp.run(['systemctl','reload','nginx'],check=True,timeout=20)
    for _ in range(50):
        lines = sp.check_output(['ss','-Hlnpt','sport = :443'],text=True,timeout=3)
        active = any('nginx' in line and line.split()[3] == WEB+':443' for line in lines.splitlines())
        if active == enabled:
            return
        time.sleep(.2)
    raise RuntimeError('Nginx socket did not change')


def verify(enabled):
    page = Path('/opt/lastvn-portal/index.html').read_bytes()
    entry_fix.verify(page,WEB)
    if enabled:
        listeners = sp.check_output(['ss','-Hlnpt','sport = :443'],text=True,timeout=5).splitlines()
        for ip,owner in ((WEB,'nginx'),(VPN,'haproxy'),('127.0.0.1','haproxy')):
            if not any(row.split()[3]==ip+':443' and owner in row for row in listeners):
                raise RuntimeError('Missing listener '+ip)
        if '/auth/telegram/callback' in front.domain.NEW.read_text():
            code = sp.check_output(['curl','-q','-sS','--noproxy','*','--max-time','8',
                    '--resolve',f'lastvn.ru:443:{WEB}','-o','/dev/null','-w','%{http_code}',
                    'https://lastvn.ru/auth/telegram/callback'])
            if code != b'303':
                raise RuntimeError('Telegram callback missing')
    # Exercise HAProxy on the original IP with the legacy hostname.
    old = front.domain.OLD
    reply = sp.check_output(['curl','-q','-fsS','--noproxy','*','--max-time','8',
             '--resolve',f'{old}:443:{VPN}','-o','/dev/null','-w','%{http_code} %{redirect_url}',
             f'https://{old}/'])
    if reply != b'302 https://lastvn.ru/':
        raise RuntimeError('Legacy redirect failed')


def write(path, data):
    st = path.stat()
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as tmp:
        name = Path(tmp.name)
        try:
            tmp.write(data.encode())
            tmp.flush()
            os.fchown(tmp.fileno(),st.st_uid,st.st_gid)
            os.fchmod(tmp.fileno(),st.st_mode & 0o777)
            os.fsync(tmp.fileno())
            os.replace(name,path)
        finally:
            name.unlink(missing_ok=True)


def switch(enabled):
    # Release the old listener first, including during rollback.
    if enabled:
        front.restart()
        reload_ng(True)
    else:
        reload_ng(False)
        front.restart()


def transaction(before, after, enabled):
    written = []
    switching = False
    try:
        for path in (HA,NG):
            if path.read_text()!=before[path]:
                raise RuntimeError('Concurrent configuration edit')
            write(path,after[path])
            written.append(path)
        nginx_test()
        switching = True
        switch(enabled)
        if enabled:
            verify(True)
    except BaseException:
        for path in reversed(written):
            if path.read_text()!=after[path]:
                raise RuntimeError('Concurrent edit, manual recovery required')
            write(path,before[path])
        if switching:
            nginx_test()
            switch(not enabled)
        print('PREVIOUS_CONFIG_RESTORED',flush=True)
        raise


def safe(p):
    if p.is_symlink() or not p.is_file() or p.stat().st_uid or p.stat().st_mode & 0o022:
        raise ValueError('Unsafe file '+str(p))


def install(mode):
    for path in (HA,NG,front.domain.NEW):
        safe(path)
    if BACK.is_symlink() or (BACK.exists() and (not BACK.is_dir() or BACK.stat().st_uid or BACK.stat().st_mode & 0o077)):
        raise ValueError('Unsafe backup')
    current = {p:p.read_text() for p in (HA,NG)}
    if BACK.exists():
        for p in current:
            safe(BACK/p.name)
        original = {p:(BACK/p.name).read_text() for p in current}
    else:
        if mode=='rollback':
            raise ValueError('Backup missing')
        original = current
    target = {HA:render_ha(original[HA]),NG:render_ng(original[NG],front.domain.NEW.read_text())}
    if current not in (original,target):
        raise ValueError('Configuration changed since backup')
    enabled = mode!='rollback'
    desired = target if enabled else original
    front.validate(desired[HA])
    nginx_test()
    if current == desired:
        verify(enabled)
        print('ALREADY_CONFIGURED')
        return
    if enabled:
        dedicated.preflight()
        verify(False)
        if not BACK.exists():
            with tempfile.TemporaryDirectory(dir=BACK.parent) as tmp:
                for p,data in original.items():
                    (Path(tmp)/p.name).write_text(data)
                Path(tmp).rename(BACK)
        print('BACKUP',BACK,flush=True)
    transaction(current, desired, enabled)
    if not enabled:
        print('ORIGINAL_CONFIG_RESTORED',flush=True)
        verify(False)
    print('NATIVE_HTTPS_OK' if enabled else 'ROLLBACK_OK')


if __name__ == '__main__':
    if os.geteuid() or not Path('/etc/lastvn-central-de').is_file() or sys.argv[1:] not in (['apply'],['rollback']):
        sys.exit('DE root: apply | rollback')
    os.umask(0o077)
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        install(sys.argv[1])
