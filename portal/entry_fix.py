"""Static LastVN update for the existing DE installation. No service restart."""
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import webfix

CURRENT='d7674b96c8bb39ce1e0adf228add1cf3d49d0c574b16d4e4777bbc8ee9dfa660'
PREVIOUS='a8688022fd6d05a417ffa6b3264cadadec432a34c1d9ccf946dc020254c0cc6d'

NEW='62b97f272c29f7ef48c1356e312314787b659f6ce3e9b0f75e367e816afdf3c6'

def verify(expected, address="127.0.0.1"):
    for port in (443,19443):
        verify_port(expected,port,address)

def verify_port(expected,port,address="127.0.0.1"):
    origin='https://lastvn.ru'+('' if port==443 else ':19443')
    url=origin+'/'
    base=['curl','-q','--noproxy','*','-fsS','--max-time','8','--resolve',f'lastvn.ru:{port}:{address}']
    if subprocess.check_output(base+[url])!=expected:
        raise RuntimeError('HTML mismatch')
    for op in ('status','me','auth_key'):
        raw=subprocess.check_output(base+['-H','Origin: '+origin,'-H','Content-Type: application/json',
            '-d',json.dumps({'op':op,'detail':'auth'}),url+'account/'])
        body=json.loads(raw)
        if op=='status':
            print(port,'AUTH',body.get('auth'),'RU',body.get('ru'),'DE',body.get('de'))
            ok=body.get('auth') is True
        elif op=='me':
            ok=body.get('screen')=='login'
        else:
            ok=body.get('kid') and body.get('public')
        if not ok:
            raise RuntimeError('API check failed: '+op)

def main():
    if sys.argv[1:] not in (['apply'],['rollback'],['check']):
        sys.exit('apply | rollback | check')
    source=Path(__file__).resolve().parent
    os.umask(0o077)
    subprocess.run([sys.executable,'-IB',str(source/'build.py')],check=True)
    if webfix.digest((source/'index.html').read_bytes())!=NEW:
        sys.exit('BUILD_MISMATCH')
    if sys.argv[1]=='check':
        print('ENTRY_BUILD_OK')
        return
    if os.geteuid() or not Path('/etc/lastvn-central-de').is_file():
        sys.exit('DE_REQUIRED')
    if sys.argv[1]=='apply' and not (Path('/opt/lastvn-portal/portal.py').read_bytes()==(source/'portal.py').read_bytes()):
        sys.exit('Use login_fix.py apply to update the backend and site together')
    webfix.BASES={CURRENT,PREVIOUS}
    webfix.BACKUP=Path('/root/lastvn-before-quiet-status.html')
    webfix.verify=verify
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        webfix.install(sys.argv[1]=='rollback')
        print('ENTRY_'+sys.argv[1].upper()+'_OK')

if __name__=='__main__':
    main()
