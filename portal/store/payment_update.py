"""One-time update of the released DE storefront and embedded Telegram bot."""
import fcntl
import getpass
import hashlib
import os
from pathlib import Path
import re
import sys
import time

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
from store.deploy import APP,UNIT,run,write,health
from store.member_build import storefront
from store.member_patch import orders

BACK=Path('/root/lastvn-store-pay-v1')
DROP=Path('/etc/systemd/system')/(UNIT+'.d')/'98-shop-transfer.conf'
MODULE=APP/'store/__init__.py'
PAGE=APP/'shop.html'
CRED=BACK/'shop.transfer'
OLD_PAGE='95ee02445443c3e4883ae45c9ce86d54714546c0d300d84da28ca2cc8288b608'
OLD_MODULE='c604960b3213cc5c4f0ab868f67ea19bec977f5277e590463bf3e8e30c8d3f05'


def credential(raw):
    match=re.fullmatch(r'(\+7[0-9]{10})(?: (?i:СБП Т-Банк|SBP T-BANK))? */ *([0-9]{16}) ([A-Z]+(?: [A-Z]+)+)', ' '.join(raw.split()))
    if not match or len(match[3])>64:
        raise SystemExit('Expected: +7XXXXXXXXXX SBP T-BANK / 16digits FIRST LAST')
    phone,card,recipient=match.groups()
    if sum((2*int(c) if int(c)<5 else 2*int(c)-9) if i%2==0 else int(c)
           for i,c in enumerate(card))%10:
        raise SystemExit('Check card number')
    return f'{phone}\n{card}\n{recipient}\n'.encode()


def prepare():
    module=orders((HERE/'__init__.py').read_text()).encode()
    versions={(OLD_MODULE,OLD_PAGE)}
    if BACK.exists():
        for path,digest in ((PAGE,OLD_PAGE),(MODULE,OLD_MODULE)):
            saved=BACK/path.name
            if not saved.is_file() or hashlib.sha256(saved.read_bytes()).hexdigest()!=digest:
                raise SystemExit('BACKUP_MISMATCH '+path.name)
        if DROP.exists():
            if DROP.read_text()!=f'[Service]\nLoadCredential=shop.transfer:{CRED}\n':
                raise SystemExit('PAYMENT_DROP_MISMATCH')
            live_page=hashlib.sha256(storefront().encode()).hexdigest()
            versions={('e092764770ad7d4ac4238bc679da50bed8e0dfc7d5cf48a4224bdd3f34f37290',live_page),
                      (hashlib.sha256(module).hexdigest(),live_page)}
    elif DROP.exists():
        raise SystemExit('MISSING_PAYMENT_BACKUP')
    if MODULE.is_symlink() or PAGE.is_symlink() or tuple(
            hashlib.sha256(path.read_bytes()).hexdigest() for path in (MODULE,PAGE)) not in versions:
        raise SystemExit('VERSION_MISMATCH store')
    compile(module,str(MODULE),'exec')
    page=storefront().encode()
    if 'только для магазина'.encode() in page or b'store_member' not in page:
        raise SystemExit('WRONG_PAGE')
    health()
    return module,page


def refresh(live):
    run('systemctl','daemon-reload')
    run('systemctl','restart',UNIT)
    for i in range(25):
        time.sleep(1)
        try:
            health()
            if live:
                pid=int(run('systemctl','show','-p','MainPID','--value',UNIT))
                folder=Path(f'/proc/{pid}/root/run/credentials')/UNIT
                if (folder/'shop.transfer').read_bytes()!=CRED.read_bytes() or not (folder/'bot.token').stat().st_size:
                    raise RuntimeError('Missing service credential')
            return
        except Exception:
            if i==24: raise


def rollback():
    for path in (MODULE,PAGE):
        write(path,(BACK/path.name).read_bytes())
    DROP.unlink(missing_ok=True)
    refresh(False)
    print('PAYMENT_ROLLED_BACK')


def apply():
    module,page=prepare()
    if CRED.is_file():
        phone,card,recipient=CRED.read_text().splitlines()
        data=credential(f'{phone} / {card} {recipient}')
        print('REUSING_PAYMENT_DETAILS')
    else:
        if not sys.stdin.isatty():
            raise SystemExit('Use interactive terminal')
        data=credential(getpass.getpass('Phone [SBP T-BANK] / card FIRST LAST (hidden): '))
    if not BACK.exists():
        BACK.mkdir(mode=0o700)
        for path in (MODULE,PAGE):
            write(BACK/path.name,path.read_bytes(),0o600)
    if not CRED.exists():
        write(CRED,data,0o600)
    previous={path:path.read_bytes() if path.exists() else None for path in (MODULE,PAGE,DROP)}
    try:
        write(DROP,f'[Service]\nLoadCredential=shop.transfer:{CRED}\n'.encode(),0o600)
        write(MODULE,module)
        write(PAGE,page)
        refresh(True)
    except BaseException:
        for path,body in previous.items():
            if body is None:
                path.unlink(missing_ok=True)
            else:
                write(path,body)
        refresh(False)
        print('PAYMENT_ROLLED_BACK')
        raise
    print('STORE_PAYMENT_OK')


if __name__=='__main__':
    if os.geteuid()!=0 or sys.argv[1:] not in (['apply'],['rollback'],['check']):
        raise SystemExit('root: check | apply | rollback')
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if sys.argv[1]=='apply': apply()
        elif sys.argv[1]=='rollback': rollback()
        else:
            prepare()
            print('PAYMENT_READY')
