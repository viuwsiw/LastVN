"""Install only the web statistics, bot menu and generated page on DE."""
import sys
from pathlib import Path
import tempfile
import runpy
import fcntl
import os
import shutil
sys.path.insert(0,str(Path(__file__).resolve().parent))
import secure_update as u

before={
    'manager.py':'3e01f1b56441aaf5561b79ac25b803f6be403667d20e44fbd2c728304f09b6b4',
    'visits.py':'1b9c8e1433b326891b19eab78b94423522ebddd9192c3f02377fb8fa5f01f004',
    'telegram_bot.py':'f771220646ad0763d6834ae904a054e43e378295387770a5aad5fa01b805497e',
    'index.html':'251c00b40f0656dbfd1289ce1c788e4e3d1577ae67dbf34a36412d053e5adda3'
}

def install():
    runpy.run_path(str(u.HERE/'build.py'))
    if u.sha(u.APP/'portal.py')!=u.sha(u.HERE/'portal.py'):
        sys.exit('UNEXPECTED_PORTAL_VERSION')
    changed=[]
    for name in before:
        target=u.APP/name
        if target.is_symlink() or target.parent.is_symlink():
            sys.exit('Unexpected link')
        if u.sha(target)==u.sha(u.HERE/name):
            continue
        if u.sha(target)!=before[name]:
            sys.exit('UNEXPECTED_VERSION '+name+' no changes')
        changed.append(name)
    if changed:
        backup=Path(tempfile.mkdtemp(dir='/root',prefix='lastvn-stats-'))
        print('BACKUP',backup,flush=True)
        for name in changed:
            shutil.copy2(u.APP/name,backup/name)
        try:
            for name in changed:
                u.replace(u.APP/name,u.HERE/name)
            u.restart()
            u.verify()
        except BaseException:
            for name in changed:
                u.replace(u.APP/name,backup/name)
            u.restart()
            print('RESTORED')
            raise
    else:
        u.verify()
    print('WEB_STATS_OK')

if __name__=='__main__':
    if os.geteuid() or not Path('/etc/lastvn-central-de').is_file():
        sys.exit('DE root required')
    os.umask(0o077)
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        install()
