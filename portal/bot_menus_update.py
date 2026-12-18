"""Pinned LastVN Telegram menu release. Run as root on the embedded bot host."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess as sp
import sys
import tempfile
import time

APP = Path('/opt/lastvn-portal')
SAVE = Path('/root/lastvn-menus-a6f77ef')
SERVICE = 'lastvn-portal.service'
URL = 'https://raw.githubusercontent.com/viuwsiw/LastVN/a6f77eff5eeb40461b6d4922772aa889b60020cc/portal/'
OLD = {
    'manager.py': '9ced3c4e3f443d36861f67887f16a613d0518c1f2f61521f491fac7163a7a73e',
    'visits.py': '27206ae405c7294161f96ebc9e1599530c195485fe240b7000fdf413aba4153d',
    'invitations.py': '0458d5fd77fd3eb73eb4fc5dd15a047d0aed547d650356d74eb07f6741a88fd6',
    'telegram_bot.py': 'f336eb76a5f38d9d1dfd9d2b5b4b14c308968f0cc33ecb119dbb6b29af9f4617',
}
NEW = {
    'manager.py': '9bfbd6a9f8d257424a22b357467ed5d92b07a0b631f1f3b7a80cb4a149a33351',
    'visits.py': '636d9f2c18facbf55d95c9f19be5896b362296cefbfdd96a9e56855905de3d05',
    'invitations.py': '0c0fe26e5021a9637b08da43cf7df73de652fe15d495b4525662ca88bbd7e626',
    'telegram_bot.py': '98442ed580f6436bc4a2da707bc1e43fa20a70be82fb3d1f24beb55a4c0a694b',
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(folder):
    if folder.is_symlink() or not folder.is_dir():
        raise ValueError('BAD_DIRECTORY ' + str(folder))
    files = {}
    for name in OLD:
        path = folder / name
        if path.is_symlink() or not path.is_file():
            raise ValueError('BAD_FILE ' + name)
        files[name] = path.read_bytes()
    return files


def require(files, hashes):
    for name, expected in hashes.items():
        if digest(files[name]) != expected:
            raise ValueError('VERSION_MISMATCH ' + name + ' ' + digest(files[name]))
        compile(files[name], name, 'exec')


def fetch():
    files = {name: sp.check_output(['curl','-q','-fsSL','--proto','=https',
                                    '--max-time','20',URL+name]) for name in NEW}
    require(files, NEW)
    return files


def write(path, data, mode):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        tmp.write(data)
        tmp.flush()
        os.fchmod(tmp.fileno(), mode)
        os.fsync(tmp.fileno())
    os.replace(tmp.name, path)


def verify():
    sp.run(['systemctl','is-active','--quiet',SERVICE], check=True, timeout=10)
    data = sp.check_output(['curl','-q','-fsS','--noproxy','*','--max-time','4',
        '--unix-socket','/run/lastvn-portal/http.sock','-H','Origin: https://lastvn.ru',
        '-H','Content-Type: application/json','-d','{"op":"status","detail":"auth"}',
        'http://localhost/account/'])
    if json.loads(data).get('auth') is not True:
        raise ValueError('PORTAL_AUTH_UNAVAILABLE')


def restart():
    sp.run(['systemctl','restart',SERVICE], check=True, timeout=120)
    for i in range(6):
        time.sleep(1)
        try:
            verify()
            return
        except (ValueError,sp.SubprocessError,OSError):
            if i == 5:
                raise


def update(action):
    before = read(APP)
    hashes = {k:digest(v) for k,v in before.items()}
    if action == 'status':
        print('MENUS', 'NEW' if hashes == NEW else 'OLD' if hashes == OLD else 'OTHER')
        verify()
        print('PORTAL_OK')
        return
    apply = action == 'apply'
    if hashes == (NEW if apply else OLD):
        verify()
        print('NO_CHANGES', 'NEW' if apply else 'OLD')
        return
    if apply:
        require(before, OLD)
        verify()
        target = fetch()
        SAVE.mkdir(mode=0o700, exist_ok=True)
        if SAVE.is_symlink() or SAVE.stat().st_uid != os.geteuid() or SAVE.stat().st_mode & 0o077:
            raise ValueError('UNSAFE_BACKUP')
        for name,data in before.items():
            write(SAVE/name,data,0o600)
        require(read(SAVE),OLD)
        write(SAVE/'update.py',Path(__file__).read_bytes(),0o600)
        print('BACKUP',SAVE,flush=True)
    else:
        for name in OLD:
            if hashes[name] not in (OLD[name],NEW[name]):
                raise ValueError('LATER_CHANGE ' + name)
        target = read(SAVE)
        require(target, OLD)
    modes = {k:(APP/k).stat().st_mode & 0o777 for k in OLD}
    changed = []
    try:
        for name,data in target.items():
            path = APP/name
            if path.is_symlink() or path.read_bytes()!=before[name]:
                raise ValueError('CONCURRENT_UPDATE ' + name)
            if before[name]!=data:
                changed.append(name)
                write(path,data,modes[name])
        require(read(APP), NEW if apply else OLD)
        restart()
    except BaseException:
        if apply and changed:
            for name in reversed(changed):
                path = APP/name
                if not path.is_symlink() and path.read_bytes()==target[name]:
                    write(path,before[name],modes[name])
            require(read(APP),OLD)
            restart()
            print('RESTORED_OLD_PORTAL_OK')
        raise
    print('MENUS_APPLIED' if apply else 'MENUS_RESTORED','PORTAL_OK')


def interrupted(*args):
    raise RuntimeError('INTERRUPTED')


if __name__ == '__main__':
    if len(sys.argv)!=2 or sys.argv[1] not in ('apply','rollback','status'):
        sys.exit('apply | rollback | status')
    if os.geteuid() or not Path('/etc/lastvn-central-de').is_file():
        sys.exit('DE_ROOT_REQUIRED')
    os.umask(0o077)
    for sig in (signal.SIGHUP,signal.SIGTERM):
        signal.signal(sig,interrupted)
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        unit = sp.check_output(['systemctl','show',SERVICE,'-p','ExecStart','-p','LoadCredential'],text=True)
        if (str(APP/'portal.py') not in unit or '--public-only' in unit or 'bot.token' not in unit
                or sp.run(['systemctl','is-active','--quiet','lastvn-poll.service']).returncode == 0):
            sys.exit('EMBEDDED_BOT_REQUIRED')
        try:
            update(sys.argv[1])
        except (ValueError, RuntimeError, OSError, sp.SubprocessError) as exc:
            sys.exit('MENUS_STOPPED '+str(exc))
