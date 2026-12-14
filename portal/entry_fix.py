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
NEW='a8688022fd6d05a417ffa6b3264cadadec432a34c1d9ccf946dc020254c0cc6d'

def verify(expected):
    url='https://lastvn.ru/'
    base=['curl','-q','--noproxy','*','-fsS','--max-time','8','--resolve','lastvn.ru:443:127.0.0.1']
    if subprocess.check_output(base+[url])!=expected:
        raise RuntimeError('HTML mismatch')
    for op in ('status','me','auth_key'):
        raw=subprocess.check_output(base+['-H','Origin: https://lastvn.ru','-H','Content-Type: application/json',
            '-d',json.dumps({'op':op,'detail':'auth'}),url+'account/'])
        body=json.loads(raw)
        if op=='status':
            print('AUTH',body.get('auth'),'RU',body.get('ru'),'DE',body.get('de'),'MAIL',body.get('mail'))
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
    webfix.BASES={CURRENT}
    webfix.BACKUP=Path('/root/lastvn-before-entry-fix.html')
    webfix.verify=verify
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        webfix.install(sys.argv[1]=='rollback')
        print('ENTRY_'+sys.argv[1].upper()+'_OK')

if __name__=='__main__':
    main()
