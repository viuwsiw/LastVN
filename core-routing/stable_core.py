"""Upgrade installed LastVN Xray binaries only, without modifying live JSON."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess as sp
import sys
import tempfile
import time
import zipfile

VERSION = '26.11.9'
ASSETS = {
    'x86_64': ('64', 'b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82'),
    'aarch64': ('arm64-v8a', '64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be'),
}
TARGETS = [Path('/usr/local/bin/xray'), Path('/usr/local/lib/lastvn-direct/xray')]
BACK = Path('/root/lastvn-xray-'+VERSION)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def version(path):
    text = sp.check_output([str(path),'version'], text=True, timeout=10)
    match = re.match(r'Xray (\d+\.\d+\.\d+)\s',text)
    if not match:
        raise ValueError('Unknown Xray build')
    return tuple(map(int,match[1].split('.')))


def fetch(folder):
    arch, expected = ASSETS[platform.machine()]
    archive = folder/'release.zip'
    url = f'https://github.com/XTLS/Xray-core/releases/download/v{VERSION}/Xray-linux-{arch}.zip'
    sp.run(['curl','-q','-fsSL','--proto','=https','--proto-redir','=https',
            '--max-time','180','--retry','2','-o',archive,url],check=True)
    if digest(archive) != expected:
        raise ValueError('Archive SHA256 mismatch')
    with zipfile.ZipFile(archive) as z:
        binary = Path(z.extract('xray', folder))
    binary.chmod(0o700)
    if version(binary) != tuple(map(int,VERSION.split('.'))):
        raise ValueError('Unexpected Xray version')
    return binary


def services(paths):
    units = set()
    for exe in Path('/proc').glob('[0-9]*/exe'):
        try:
            if os.readlink(exe) not in map(str,paths):
                continue
            group = (exe.parent/'cgroup').read_text()
        except (FileNotFoundError,ProcessLookupError,PermissionError):
            continue
        match = re.search(r'/((?:xray|lastvn-[\w.-]+|lastos-[\w.-]+)\.service)(?:/|$)',group,re.M)
        if not match:
            raise ValueError('Unmanaged Xray process. No changes made.')
        units.add(match[1])
    return sorted(units,key=lambda u: (u!='lastos-limits.service',u=='xray.service',u))


def replace(source, target, mode):
    with tempfile.TemporaryDirectory(dir=target.parent) as tmp:
        draft = Path(tmp)/'xray'
        shutil.copyfile(source,draft)
        draft.chmod(mode)
        os.replace(draft,target)


def restart(units):
    for unit in units:
        sp.run(['systemctl','restart',unit],check=True,timeout=90)
    if units:
        time.sleep(3)
    for unit in units:
        sp.run(['systemctl','is-active','--quiet',unit],check=True,timeout=10)


def restore():
    info = json.loads((BACK/'manifest.json').read_text())
    for item in info['files']:
        target = Path(item['path'])
        old = BACK/item['backup']
        if (target not in TARGETS or target.is_symlink() or digest(old)!=item['sha']
                or digest(target) not in (info['new'],item['sha'])):
            raise ValueError('Version changed or invalid backup')
    for item in info['files']:
        replace(BACK/item['backup'],Path(item['path']),item['mode'])
    restart(info['units'])
    BACK.rename(BACK.with_name(BACK.name+'.restored.'+str(time.time_ns())))
    print('XRAY_ROLLBACK_OK')


def update():
    installed = [p for p in TARGETS if p.is_file()]
    if not installed:
        raise ValueError('No LastVN Xray binary')
    paths = []
    for path in installed:
        st = path.stat()
        if path.is_symlink() or st.st_uid != os.geteuid() or st.st_mode & 0o022:
            raise ValueError('Custom binary or permissions: '+str(path))
        v = version(path)
        print(path, '.'.join(map(str,v)),flush=True)
        if v < tuple(map(int,VERSION.split('.'))):
            if os.listxattr(path) or st.st_gid != os.getegid() or st.st_mode & 0o6000:
                raise ValueError('Custom binary metadata: '+str(path))
            paths.append(path)
    if not paths:
        print('XRAY_CURRENT_OR_NEWER_NO_RESTART')
        return
    if BACK.exists():
        raise ValueError('Existing backup: '+str(BACK))
    with tempfile.TemporaryDirectory(dir=BACK.parent) as tmp:
        folder = Path(tmp)
        binary = fetch(folder)
        units = services(paths)
        files = []
        backup = folder/'backup'
        backup.mkdir(mode=0o700)
        for i,path in enumerate(paths):
            old = backup/str(i)
            shutil.copyfile(path,old)
            files.append(dict(path=str(path), backup=old.name, sha=digest(old),
                              mode=path.stat().st_mode & 0o777))
        (backup/'manifest.json').write_text(json.dumps(dict(files=files,units=units,new=digest(binary))))
        shutil.copyfile(__file__,backup/'rollback.py')
        backup.rename(BACK)
        try:
            for path,item in zip(paths,files):
                if digest(path)!=item['sha']:
                    raise ValueError('Concurrent update')
                replace(binary,path,item['mode'])
            restart(units)
        except BaseException:
            restore()
            raise
        print('XRAY_UPDATED',VERSION,*units)


if __name__=='__main__':
    if os.geteuid() or sys.argv[1:] not in (['apply'],['rollback']):
        raise SystemExit('root: stable_core.py apply|rollback')
    os.umask(0o077)
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        (update if sys.argv[1]=='apply' else restore)()
