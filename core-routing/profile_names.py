"""Install just the DE feed label filter, preserving the deployed generator."""
import ast
import inspect
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

SUB = Path('/usr/local/sbin/lastos-subscriptions')
BACK = Path('/root/lastvn-names-v1')
SOCKET = Path('/run/lastvn-subscription/http.sock')
UNIT = 'lastvn-subscription'


def _lastvn_names(generate):
    import base64
    import binascii
    from functools import wraps
    from urllib.parse import parse_qs, quote, unquote, urlsplit

    @wraps(generate)
    def named(*args, **kwargs):
        data = generate(*args, **kwargs)
        if not isinstance(data, bytes):
            return data
        try:
            lines = base64.b64decode(data, validate=True).decode().splitlines(keepends=True)
        except (binascii.Error, ValueError):
            return data
        changed = False
        for i, line in enumerate(lines):
            if not line.startswith('vless://'):
                continue
            body, _, fragment = line.partition('#')
            name = unquote(fragment.rstrip('\r\n'))
            prefix = 'LastVN | 🇩🇪 '
            if not name.startswith(prefix):
                continue
            try:
                url = urlsplit(body)
                params = parse_qs(url.query)
                port = url.port
            except ValueError:
                continue
            label = name[len(prefix):]
            if (label in ('WebSocket', 'WebSocket ⚡') and params.get('type') == ['ws']
                    and params.get('security') == ['tls']):
                label = 'WebSocket 1 ⚡⚡' if port == 19450 else 'WebSocket 2 ⚡⚡ (AdBlock YT)'
            elif (label in ('TCP + Reality', 'TCP + REALITY') and params.get('type',['tcp']) in (['tcp'],['raw'])
                  and params.get('security') == ['reality']):
                label = 'TCP + Reality ⚡'
            else:
                continue
            lines[i] = body + '#' + quote(prefix + label, safe='') + fragment[len(fragment.rstrip('\r\n')):]
            changed = True
        return base64.b64encode(''.join(lines).encode()) if changed else data
    return named


def patch(old):
    text = old.decode()
    anchor = '\ndef branded_profile('
    if text.count(anchor)!=1 or '_lastvn_names' in text:
        raise RuntimeError('UNKNOWN_OR_ALREADY_NAMED')
    node, = [f for f in ast.parse(text).body if isinstance(f,ast.FunctionDef) and f.name=='branded_profile']
    lines=text.splitlines(keepends=True)
    lines.insert(node.end_lineno, '\n\n'+inspect.getsource(_lastvn_names)+'\n\nbranded_profile = _lastvn_names(branded_profile)\n')
    result=''.join(lines)
    compile(result,'subscription','exec')
    return result.encode()


def write(expected, data):
    with tempfile.TemporaryDirectory(dir=SUB.parent) as tmp:
        path=Path(tmp)/'new'
        path.write_bytes(data)
        st=SUB.stat()
        os.chown(path, st.st_uid, st.st_gid)
        path.chmod(st.st_mode & 0o777)
        if SUB.is_symlink() or SUB.read_bytes()!=expected:
            raise RuntimeError('GENERATOR_CHANGED')
        os.replace(path,SUB)


def restart():
    subprocess.run(['systemctl','restart',UNIT],check=True,timeout=60)
    for _ in range(20):
        time.sleep(.5)
        if SOCKET.is_socket() and subprocess.run(['systemctl','is-active','--quiet',UNIT],timeout=5).returncode==0:
            time.sleep(1)
            if SOCKET.is_socket():
                subprocess.run(['systemctl','is-active','--quiet',UNIT],check=True,timeout=5)
                return
    raise RuntimeError('SUBSCRIPTION_NOT_READY')


def rename_ws2(old):
    source = old.decode()
    before = "'WebSocket 2 ⚡⚡'"
    after = "'WebSocket 2 ⚡⚡ (AdBlock YT)'"
    if source.count('def _lastvn_names(') != 1 or source.count('branded_profile = _lastvn_names(branded_profile)') != 1:
        raise RuntimeError('UNKNOWN_GENERATOR')
    if source.count(before) + source.count(after) != 1:
        raise RuntimeError('UNKNOWN_WS2_LABEL')
    result = source.replace(before, after)
    compile(result, 'subscription', 'exec')
    return result.encode()


def deploy(rollback, transform=patch):
    if SUB.is_symlink() or SUB.stat().st_uid != os.geteuid() or SUB.stat().st_mode & 0o022 or BACK.is_symlink():
        raise RuntimeError('UNSAFE_PATH')
    old=SUB.read_bytes()
    if rollback:
        new=(BACK/'original').read_bytes()
        expected = transform(new)
        # A v1 backup can predate the optional WS2 suffix.
        legacy = (transform is patch and
                  expected.replace(b" (AdBlock YT)'", b"'", 1) == old)
        if expected != old and not legacy:
            raise RuntimeError('LATER_CHANGE_PRESERVED')
    else:
        new=transform(old)
        if new == old:
            print('NAMES_UNCHANGED')
            return
        if BACK.exists():
            raise RuntimeError('NAMES_BACKUP_EXISTS')
        if not SOCKET.is_socket():
            raise RuntimeError('SUBSCRIPTION_SOCKET_MISSING')
        subprocess.run(['systemctl','is-active','--quiet',UNIT],check=True,timeout=5)
        with tempfile.TemporaryDirectory(dir=BACK.parent) as tmp:
            folder=Path(tmp)/'backup'
            folder.mkdir(mode=0o700)
            (folder/'original').write_bytes(old)
            (folder/'names.py').write_bytes(Path(__file__).read_bytes())
            folder.rename(BACK)
    write(old,new)
    try:
        restart()
    except BaseException:
        write(new,old)
        subprocess.run(['systemctl','reset-failed',UNIT],timeout=5)
        restart()
        if not rollback:
            BACK.rename(BACK.with_name(BACK.name+'.failed.'+str(time.time_ns())))
        raise
    if rollback:
        BACK.rename(BACK.with_name(BACK.name+'.restored.'+str(time.time_ns())))
    print('NAMES_ROLLBACK_OK' if rollback else 'NAMES_APPLIED')


if __name__=='__main__':
    import fcntl
    if os.geteuid() or not Path('/etc/lastvn-central-de').is_file() or sys.argv[1:] not in (['apply'],['rollback'],['ws2-apply'],['ws2-rollback']):
        sys.exit('DE generator only: apply|rollback|ws2-apply|ws2-rollback')
    ws2 = sys.argv[1].startswith('ws2-')
    if ws2:
        BACK = Path('/root/lastvn-names-ws2-yt')
    os.umask(0o077)
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        deploy(sys.argv[1].endswith('rollback'), rename_ws2 if ws2 else patch)
