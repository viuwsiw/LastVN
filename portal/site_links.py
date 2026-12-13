"""Only change the website links in the installed DE subscription helper and card."""
import fcntl
import os
from pathlib import Path
import tempfile
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parent))
import install as i


def patch(old):
    start=old.index('def card(')
    end=old.index('def account_for(',start)
    card=old[start:end]
    if 'return classic_card(' not in card or 'https://lastvn.ru/' not in card:
        raise ValueError('Unknown card layout')
    card=card.replace('<a href="https://92-243-74-67.sslip.io/" rel="noreferrer">92-243-74-67.sslip.io</a>','')
    card=card.replace('href="/#questions"','href="https://lastvn.ru/#questions"').replace(
        'href="/#account"','href="https://lastvn.ru/#account"').replace(
        'class="home" href="/"','class="home" href="https://lastvn.ru/"')
    for suffix in ('','#questions','#account'):
        href='href="https://lastvn.ru/'+suffix+'"'
        card=card.replace(href+'>',href+' rel="noreferrer">')
    if 'sslip.io' in card:
        raise ValueError('Unexpected legacy link')
    result=i.links(old[:start]+card+old[end:])
    compile(result,str(i.SUB),'exec')
    return result


def restart():
    i.run('systemctl','restart','lastvn-subscription')
    for _ in range(30):
        if Path('/run/lastvn-subscription/http.sock').is_socket():
            return
        time.sleep(.25)
    raise RuntimeError('Subscription service unavailable')


def update():
    old=i.SUB.read_text()
    new=patch(old)
    if old!=new:
        backup=Path(tempfile.mkdtemp(dir='/root',prefix='lastvn-links-'))/i.SUB.name
        backup.write_text(old)
        print('BACKUP',backup)
        if i.SUB.read_text()!=old:
            sys.exit('Concurrent change')
        try:
            i.save(i.SUB,new)
            restart()
            i.check_profiles()
        except BaseException:
            i.save(i.SUB,old)
            restart()
            print('LINKS_RESTORED')
            raise
    else:
        i.check_profiles()
    print('LASTVN_RU_LINKS_OK')


if __name__=='__main__':
    if os.geteuid() or not Path('/etc/lastvn-central-de').exists() or i.SUB.is_symlink():
        sys.exit('DE root required')
    os.umask(0o077)
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        update()
