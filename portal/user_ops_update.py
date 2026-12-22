"""Patch installed DE components in place, preserving local customizations."""
import fcntl
import os
from pathlib import Path
import shutil
import subprocess as sp
import tempfile
import time

CLI = Path('/usr/local/sbin/lastvn')
HQ = Path('/opt/lastvn-hq/hq.py')
BOT = Path('/opt/lastvn-portal/manager_service.py')
READY = Path('/run/lastvn-hq/ready')

ASSETS = '''  chmod 644 "$WEB"/*.html "$WEB"/logo.png
  if [[ -e $WEB/down.bin ]]; then chmod 644 "$WEB/down.bin"; fi
'''
STATIC = "        if (count+1)*cfg['cir']*(2 if cfg['shared'] else 1)>cfg['pool']:"
FLOOR = "        if (count+1)*(2 if cfg['shared'] else 1)>cfg['pool']:"
FIT = """    # Divide the directional budget across enabled accounts, in whole Mbps.
    validate(cfg, [])
    if ports:
        budget = cfg['pool'] // (2 if cfg['shared'] else 1)
        cfg = dict(cfg, cir=min(cfg['cir'], budget // len(ports)))
"""


def patch(path, text):
    if path == CLI:
        start = text.index('rebuild_subs() {')
        end = text.index('\n}', start)
        body = text[start:end]
        if 'logo.png' not in body and '*.html' not in body:
            return text
        if ASSETS.rstrip() not in body:
            raise ValueError('Unknown rebuild_subs')
        return text[:start] + body.replace('\n' + ASSETS.rstrip(), '') + text[end:]
    if path == BOT:
        if FLOOR in text:
            return text
        old, new = STATIC, FLOOR
    else:
        if FIT in text:
            return text
        old = '    plan.reported = tuple(excluded)\n    validate(cfg, ports)'
        new = old.replace('    validate(cfg, ports)', FIT + '    validate(cfg, ports)')
    if text.count(old) != 1:
        raise ValueError('Unknown version ' + str(path))
    return text.replace(old, new)


def install(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        tmp = Path(out.name)
        out.write(data)
    try:
        shutil.copystat(path, tmp)
        os.chown(tmp, path.stat().st_uid, path.stat().st_gid)
        os.utime(tmp, None)
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def apply():
    changes = {}
    for path in (CLI, HQ, BOT):
        if path.is_symlink() or path.stat().st_uid != 0:
            raise ValueError(str(path))
        old = path.read_text()
        new = patch(path, old)
        if path == CLI:
            sp.run(['bash', '-n'], input=new, text=True, check=True)
        else:
            compile(new, str(path), 'exec')
        if new != old:
            changes[path] = new.encode()
    if not changes:
        print('ALREADY_PATCHED')
        return
    if sp.run(['systemctl', 'is-active', '--quiet', 'lastvn-hq']).returncode:
        raise RuntimeError('HQ_INACTIVE')
    backup = Path(tempfile.mkdtemp(prefix='lastvn-users-', dir='/root'))
    print('BACKUP', backup, flush=True)
    for path in changes:
        shutil.copy2(path, backup / path.name)
    restarted = False
    try:
        for path, data in changes.items():
            install(path, data)
        if HQ in changes:
            sp.run(['python3', '-B', str(HQ), 'check'], check=True)
            stamp = time.time_ns()
            restarted = True
            sp.run(['systemctl', 'restart', 'lastvn-hq'], check=True)
            for _ in range(60):
                if READY.exists() and READY.stat().st_mtime_ns >= stamp:
                    break
                time.sleep(.5)
            else:
                raise RuntimeError('HQ_NOT_READY')
        if BOT in changes:
            sp.run(['systemctl', 'try-restart', 'lastvn-manager.service'], check=True)
    except BaseException:
        for path in changes:
            install(path, (backup / path.name).read_bytes())
        if restarted:
            sp.run(['systemctl', 'restart', 'lastvn-hq'])
        if BOT in changes:
            sp.run(['systemctl', 'try-restart', 'lastvn-manager.service'])
        raise
    print('USER_OPS_PATCHED')


if __name__ == '__main__':
    if os.geteuid() or not Path('/etc/lastvn-central-de').is_file():
        raise SystemExit('DE_ROOT_ONLY')
    with open('/run/lock/lastos-admin.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        apply()
