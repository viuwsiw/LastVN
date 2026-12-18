"""Reversible DE-only change to the LastOS upload reader. No Xray/HQ edits."""
import ast
import fcntl
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

TARGET = Path('/usr/local/sbin/lastos-limits')
BACK = Path('/root/lastvn-upload-v1')
SERVICE = 'lastos-limits'


def patch(data):
    # Keep asyncio's existing backpressure thresholds. Change only the upper
    # bound of the upload read, which returns immediately on partial input.
    tree = ast.parse(data)
    methods = [method for cls in tree.body if isinstance(cls,ast.ClassDef) and cls.name=='Meter'
               for method in cls.body if isinstance(method,ast.AsyncFunctionDef) and method.name=='upload']
    if len(methods)!=1:
        raise RuntimeError('UNSUPPORTED_UPLOAD')
    reads = [n for n in ast.walk(methods[0]) if isinstance(n,ast.Call)
             and ast.unparse(n.func)=='reader.read']
    if len(reads)!=1 or ast.unparse(reads[0]) not in ('reader.read(65536)','reader.read(131072)'):
        raise RuntimeError('UNSUPPORTED_OR_ALREADY_TUNED')
    arg=reads[0].args[0]
    lines=data.splitlines(keepends=True)
    line=lines[arg.lineno-1]
    if line[arg.col_offset:arg.end_col_offset]!=str(arg.value).encode():
        raise RuntimeError('CUSTOM_READ_SIZE')
    lines[arg.lineno-1]=line[:arg.col_offset]+b'262144'+line[arg.end_col_offset:]
    result=b''.join(lines)
    compile(result,str(TARGET),'exec')
    return result


def ready():
    if subprocess.run(['systemctl','is-active','--quiet',SERVICE],timeout=5).returncode:
        return False
    if not Path('/run/lastos-limits/control.sock').is_socket():
        return False
    ports = {16099} | {s['port'] for s in json.loads(Path('/etc/lastos-limits.json').read_bytes()).values()}
    listening = {int(f[1].split(':')[1],16)
                 for row in Path('/proc/net/tcp').read_text().splitlines()[1:]
                 if (f:=row.split())[3]=='0A' and f[1].startswith('0100007F:')}
    return ports <= listening


def restart():
    subprocess.run(['systemctl','reset-failed',SERVICE],timeout=10,check=True)
    subprocess.run(['systemctl','restart',SERVICE],timeout=100,check=True)
    for _ in range(30):
        time.sleep(.5)
        if ready():
            time.sleep(2)
            if ready():
                return
    raise RuntimeError('METER_NOT_READY')


def replace(expected, data):
    with tempfile.TemporaryDirectory(dir=TARGET.parent) as tmp:
        path=Path(tmp)/'new'
        path.write_bytes(data)
        st=TARGET.stat()
        os.chown(path,st.st_uid,st.st_gid)
        path.chmod(st.st_mode & 0o777)
        if TARGET.is_symlink() or TARGET.read_bytes()!=expected:
            raise RuntimeError('METER_CHANGED')
        os.replace(path,TARGET)


def rollback():
    if BACK.is_symlink() or not BACK.is_dir():
        raise RuntimeError('NO_UPLOAD_BACKUP')
    original=(BACK/'original').read_bytes()
    installed=(BACK/'installed').read_bytes()
    if original==installed or patch(original)!=installed:
        raise RuntimeError('INVALID_BACKUP')
    current=TARGET.read_bytes()
    if current==installed:
        replace(installed,original)
    elif current!=original:
        raise RuntimeError('LATER_CHANGE_PRESERVED')
    restart()
    BACK.rename(BACK.with_name(BACK.name+'.restored.'+str(time.time_ns())))
    print('UPLOAD_ROLLBACK_OK')


def apply():
    if BACK.exists() or BACK.is_symlink():
        raise RuntimeError('UPLOAD_BACKUP_EXISTS')
    original=TARGET.read_bytes()
    installed=patch(original)
    if not ready():
        raise RuntimeError('METER_NOT_READY')
    with tempfile.TemporaryDirectory(dir=BACK.parent) as tmp:
        folder=Path(tmp)/'backup'
        folder.mkdir(mode=0o700)
        (folder/'original').write_bytes(original)
        (folder/'installed').write_bytes(installed)
        (folder/'upload.py').write_bytes(Path(__file__).read_bytes())
        folder.rename(BACK)
    try:
        replace(original,installed)
        restart()
    except BaseException:
        if TARGET.read_bytes()==installed:
            rollback()
        elif TARGET.read_bytes()==original:
            BACK.rename(BACK.with_name(BACK.name+'.unused.'+str(time.time_ns())))
        raise
    print('UPLOAD_APPLIED')


def interrupted(signum, frame):
    raise RuntimeError('INTERRUPTED')


if __name__=='__main__':
    if os.geteuid() or not Path('/etc/lastvn-central-de').is_file() or sys.argv[1:] not in (['apply'],['rollback']):
        sys.exit('DE root: apply|rollback')
    os.umask(0o077)
    for sig in (signal.SIGHUP,signal.SIGTERM):
        signal.signal(sig,interrupted)
    try:
        with open('/run/lock/lastos-admin.lock','a') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            if TARGET.is_symlink() or TARGET.stat().st_uid or TARGET.stat().st_mode & 0o022:
                raise RuntimeError('UNSAFE_TARGET')
            (apply if sys.argv[1]=='apply' else rollback)()
    except (RuntimeError,subprocess.SubprocessError,OSError) as exc:
        sys.exit('UPLOAD_STOPPED '+str(exc))
