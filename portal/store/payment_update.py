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
    match=re.fullmatch(r'(\+7[0-9]{10})(?: СБП Т-Банк)? / ([0-9]{16}) ([A-Z]+(?: [A-Z]+)+)', ' '.join(raw.split()))
    if not match or len(match[3])>64:
        raise SystemExit('Expected: +7XXXXXXXXXX / 16digits FIRST LAST')
    phone,card,recipient=match.groups()
    if sum((2*int(c) if int(c)<5 else 2*int(c)-9) if i%2==0 else int(c)
           for i,c in enumerate(card))%10:
        raise SystemExit('Check card number')
    return f'{phone}\n{card}\n{recipient}\n'.encode()


def prepare():
    if BACK.exists() or DROP.exists():
        raise SystemExit('PAYMENT_UPDATE_ALREADY_STAGED')
    for path,digest in ((PAGE,OLD_PAGE),(MODULE,OLD_MODULE)):
        if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest()!=digest:
            raise SystemExit('VERSION_MISMATCH '+path.name)
    module=orders((HERE/'__init__.py').read_text()).encode()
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
    if not sys.stdin.isatty():
        raise SystemExit('Use interactive terminal')
    data=credential(getpass.getpass('SBP / card FIRST LAST (hidden): '))
    BACK.mkdir(mode=0o700)
    for path in (MODULE,PAGE):
        write(BACK/path.name,path.read_bytes(),0o600)
    write(CRED,data,0o600)
    try:
        write(DROP,f'[Service]\nLoadCredential=shop.transfer:{CRED}\n'.encode(),0o600)
        write(MODULE,module)
        write(PAGE,page)
        refresh(True)
    except BaseException:
        rollback()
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
