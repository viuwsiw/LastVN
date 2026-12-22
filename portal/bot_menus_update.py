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
SAVE = Path('/root/lastvn-invites-8b245b7')
SERVICE = 'lastvn-portal.service'
URL = 'https://raw.githubusercontent.com/viuwsiw/LastVN/8b245b76f87e6275dc21e2788536a2762ad61f5c/portal/'
OLD = {
    'manager.py': '9ced3c4e3f443d36861f67887f16a613d0518c1f2f61521f491fac7163a7a73e',
    'visits.py': '27206ae405c7294161f96ebc9e1599530c195485fe240b7000fdf413aba4153d',
    'invitations.py': '0458d5fd77fd3eb73eb4fc5dd15a047d0aed547d650356d74eb07f6741a88fd6',
    'telegram_bot.py': 'f336eb76a5f38d9d1dfd9d2b5b4b14c308968f0cc33ecb119dbb6b29af9f4617',
}
MENUS = {
    'manager.py': '9bfbd6a9f8d257424a22b357467ed5d92b07a0b631f1f3b7a80cb4a149a33351',
    'visits.py': '636d9f2c18facbf55d95c9f19be5896b362296cefbfdd96a9e56855905de3d05',
    'invitations.py': '0c0fe26e5021a9637b08da43cf7df73de652fe15d495b4525662ca88bbd7e626',
    'telegram_bot.py': '98442ed580f6436bc4a2da707bc1e43fa20a70be82fb3d1f24beb55a4c0a694b',
}


LIMITS = {**MENUS, 'telegram_bot.py': 'dc3220b0521aea48b3bf2e24a6a0bf93bdf87c0c8247fa8c4f270e5b66c76837'}


INCY = {**LIMITS, 'telegram_bot.py': 'd7f9ed116a1b954ed484d582d93448ccd657d831c10a5954f0096a4c9dad14a6'}


NEW = {**INCY, 'invitations.py': 'de61614101a0f1302cc01026b1601735cf88f69f328e4bb13530b02b5af691bd'}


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


def unit_fields(name, *keys):
    output = sp.check_output(['systemctl','show',name,'--property='+','.join(keys)],
                             text=True, timeout=10)
    return dict(line.split('=',1) for line in output.splitlines() if '=' in line)


def check_host(action):
    poll = sp.run(['systemctl','is-active','lastvn-poll.service'],
                  text=True, capture_output=True, timeout=10)
    if poll.stdout.strip() not in ('inactive','failed','unknown') or poll.returncode not in (3,4):
        raise ValueError('SEPARATE_POLL_ACTIVE_OR_UNKNOWN')
    unit = unit_fields(SERVICE,'ExecStart','MainPID','ActiveState','NeedDaemonReload')
    command = unit.get('ExecStart','')
    if '--public-only' in command:
        raise ValueError('PUBLIC_ONLY_PORTAL')
    if str(APP/'portal.py') not in command:
        raise ValueError('UNEXPECTED_PORTAL_EXEC')
    if action == 'rollback':
        # The failed service might have no PID. update() still pins all four files.
        return
    if unit.get('NeedDaemonReload') == 'yes':
        raise ValueError('UNIT_CHANGED_ON_DISK')
    pid = int(unit.get('MainPID','0'))
    if unit.get('ActiveState')!='active' or pid < 1:
        raise ValueError('PORTAL_INACTIVE')
    root = Path('/proc')/str(pid)
    args = (root/'cmdline').read_bytes().split(b'\0')
    if os.fsencode(APP/'portal.py') not in args or b'--public-only' in args:
        raise ValueError('UNEXPECTED_RUNNING_PORTAL')
    # systemctl show may omit LoadCredential. Check metadata in the running
    # unit's mount namespace, without opening the credential or dumping env.
    credential = root/'root/run/credentials'/SERVICE/'bot.token'
    if not credential.is_file() or credential.stat().st_size == 0:
        raise ValueError('NO_RUNTIME_BOT_CREDENTIAL')
    if unit_fields(SERVICE,'MainPID').get('MainPID') != str(pid):
        raise ValueError('PORTAL_PID_CHANGED')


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
            check_host("status")
            return
        except (ValueError,sp.SubprocessError,OSError):
            if i == 5:
                raise


def update(action):
    before = read(APP)
    hashes = {k:digest(v) for k,v in before.items()}
    if action == 'status':
        print('MENUS', 'INVITES' if hashes == NEW else 'PREVIOUS' if hashes in (OLD,MENUS,LIMITS,INCY) else 'OTHER')
        verify()
        print('PORTAL_OK')
        return
    apply = action == 'apply'
    if apply:
        previous = INCY if hashes == INCY else LIMITS if hashes == LIMITS else MENUS if hashes == MENUS else OLD
    else:
        target = read(SAVE)
        saved = {k:digest(v) for k,v in target.items()}
        previous = INCY if saved == INCY else LIMITS if saved == LIMITS else MENUS if saved == MENUS else OLD
        require(target, previous)
    if hashes == (NEW if apply else previous):
        verify()
        print('NO_CHANGES', 'INVITES' if apply else 'PREVIOUS')
        return
    if apply:
        require(before, previous)
        verify()
        target = fetch()
        SAVE.mkdir(mode=0o700, exist_ok=True)
        if SAVE.is_symlink() or SAVE.stat().st_uid != os.geteuid() or SAVE.stat().st_mode & 0o077:
            raise ValueError('UNSAFE_BACKUP')
        for name,data in before.items():
            write(SAVE/name,data,0o600)
        require(read(SAVE),previous)
        write(SAVE/'update.py',Path(__file__).read_bytes(),0o600)
        print('BACKUP',SAVE,flush=True)
    else:
        for name in OLD:
            if hashes[name] not in (previous[name],NEW[name]):
                raise ValueError('LATER_CHANGE ' + name)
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
        require(read(APP), NEW if apply else previous)
        restart()
    except BaseException:
        if apply and changed:
            for name in reversed(changed):
                path = APP/name
                if not path.is_symlink() and path.read_bytes()==target[name]:
                    write(path,before[name],modes[name])
            require(read(APP),previous)
            restart()
            print('RESTORED_OLD_PORTAL_OK')
        raise
    print('INVITES_APPLIED' if apply else 'MENUS_RESTORED','PORTAL_OK')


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
        try:
            if sys.argv[1]=='apply':
                sp.run(['/usr/bin/python3','-IB','-c','import qrcode, PIL.Image'], check=True)
            check_host(sys.argv[1])
            update(sys.argv[1])
        except (ValueError, RuntimeError, OSError, sp.SubprocessError) as exc:
            sys.exit('MENUS_STOPPED '+str(exc))
