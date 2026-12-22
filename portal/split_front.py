"""DE HAProxy fallback for a TLS ClientHello split across records."""
from pathlib import Path
import sys
import subprocess as sp
import os
import tempfile
import fcntl
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import domain

LUA = domain.FRONT.with_name('split_hello.lua')
BACKUP = Path('/root/lastvn-before-split.cfg')
SERVICE = 'lastvn-front'


def render(original, lua):
    if original != domain.front((HERE/'front.cfg').read_text()):
        raise ValueError('Unknown front configuration')
    return original.replace('global\n',f'global\n    lua-load {lua}\n').replace(
        '    tcp-request content accept', '''    tcp-request content lua.lastvn_sni if { req.ssl_hello_type 1 } !{ req.ssl_sni -i lastvn.ru 92-243-74-67.sslip.io }
    tcp-request content accept''').replace('    default_backend existing','''    use_backend lastvn_ru if { var(txn.lastvn_sni) -m str lastvn.ru }
    use_backend portal if { var(txn.lastvn_sni) -m str 92-243-74-67.sslip.io }
    default_backend existing''')


def write(path, data, mode):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        name = Path(tmp.name)
        try:
            tmp.write(data.encode())
            tmp.flush()
            os.fchmod(tmp.fileno(),mode)
            os.fsync(tmp.fileno())
            os.replace(name,path)
        finally:
            name.unlink(missing_ok=True)


def validate(cfg):
    with tempfile.NamedTemporaryFile() as tmp:
        tmp.write(cfg.encode())
        tmp.flush()
        sp.run(['/usr/sbin/haproxy','-c','-f',tmp.name],check=True,timeout=10)


def verify():
    import json
    from webfix import verify as pages
    pages(Path('/opt/lastvn-portal/index.html').read_bytes())
    for port in (443,19443):
        origin = 'https://lastvn.ru'+('' if port==443 else ':19443')
        for op in ('status','me','auth_key'):
            result = json.loads(sp.check_output([
                'curl','-q','-fsS','--noproxy','*','--max-time','7',
                '--resolve',f'lastvn.ru:{port}:127.0.0.1',
                '-H','Origin: '+origin,'-H','Content-Type: application/json',
                '-d',json.dumps({'op':op,'detail':'auth'}),origin+'/account/']))
            if not (result.get('auth') is True if op=='status' else
                    result.get('screen')=='login' if op=='me' else
                    result.get('kid') and result.get('public')):
                raise RuntimeError('API failed '+op)
        print(port,'API_OK')


def restart():
    sp.run(['systemctl','restart',SERVICE],check=True,timeout=40)
    time.sleep(1)
    sp.run(['systemctl','is-active','--quiet',SERVICE],check=True,timeout=5)


def install(undo):
    original = domain.front((HERE/'front.cfg').read_text())
    target = render(original,LUA)
    script = (HERE/'split_hello.lua').read_text()
    for path in (domain.FRONT,LUA,BACKUP):
        if path.is_symlink() or (path.exists() and
                (not path.is_file() or path.stat().st_uid or path.stat().st_mode & 0o022)):
            raise ValueError('Unsafe file '+str(path))
    current = domain.FRONT.read_text()
    if current not in (original,target):
        raise ValueError('Unknown front, no changes')
    if BACKUP.exists() and BACKUP.read_text()!=original:
        raise ValueError('Different backup')
    if LUA.exists() and LUA.read_text()!=script:
        raise ValueError('Different Lua script')
    validate(original)
    if undo:
        if current == original:
            print('ALREADY_ORIGINAL')
            return
        if not BACKUP.exists():
            raise ValueError('Missing backup')
        write(domain.FRONT,original,0o644)
        restart()
        print('FRONT_RESTORED')
        verify()
        return
    if current == target:
        validate(target)
        verify()
        print('ALREADY_APPLIED')
        return
    import test_split_front
    test_split_front.test('/usr/sbin/haproxy',render(original,HERE/'split_hello.lua'))
    verify()
    if not BACKUP.exists():
        write(BACKUP,original,0o600)
    if not LUA.exists():
        write(LUA,script,0o644)
    validate(target)
    if domain.FRONT.read_text()!=original:
        raise RuntimeError('Concurrent edit')
    try:
        write(domain.FRONT,target,0o644)
        restart()
        verify()
    except BaseException:
        if domain.FRONT.read_text()==target:
            write(domain.FRONT,original,0o644)
            restart()
            print('FRONT_RESTORED')
        raise
    print('FRONT_SPLIT_OK')


if __name__=='__main__':
    if sys.argv[1:] not in (['apply'],['rollback']) or not __debug__:
        sys.exit('Use apply or rollback without -O')
    if os.geteuid() or not Path('/etc/lastvn-central-de').is_file():
        sys.exit('DE_REQUIRED')
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        install(sys.argv[1]=='rollback')
