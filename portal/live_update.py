"""DE live UI upgrade. Domain diagnostics are a separate maintenance action."""
import difflib
import fcntl
import hashlib
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile
import time

APP=Path('/opt/lastvn-portal')
METER=Path('/usr/local/sbin/lastos-limits')
TMP=Path('/etc/tmpfiles.d/lastvn-live.conf')
DROP=Path('/etc/systemd/system/lastvn-portal.service.d/80-live.conf')
BASE='cdf28a4160e7635b902b9478e1d6c35a32d66d26'
REV='920758b9df36fab35e93196b20c27cbc0e8ae2fc'
HASHES={('920758b9df36fab35e93196b20c27cbc0e8ae2fc', 'telegram_bot.py'): '2271d69ec1e5b7efb11e2314becfc37c87f054a62eb67c97a171b7cc28a17c2b',
    ('920758b9df36fab35e93196b20c27cbc0e8ae2fc', 'vpn_sessions.py'): 'fa4dda3c3b05b1b4cc48c27455685d8fac518d3dc3ca326052a654933e1e05ad',
    ('920758b9df36fab35e93196b20c27cbc0e8ae2fc', 'domain_meter.py'): 'ae8fc3f2f20312e0d11ae30f7bc0ec2613d46959db73157e291de224c8475c2d',
    ('920758b9df36fab35e93196b20c27cbc0e8ae2fc', 'domain_stats.py'): '389ec073f1d3b9f7b4e6f36ad1c808724b89c8d44ba84080e4384acafa6efb27',
    ('920758b9df36fab35e93196b20c27cbc0e8ae2fc', 'live_admin.py'): 'b80a099519f7b214ab10e0f6b726d375f9c7100ebf889ff62eb92ccb0c27d23a',
    ('cdf28a4160e7635b902b9478e1d6c35a32d66d26', 'telegram_bot.py'): '6f42edd39001875a259bc9efe4cc864894f8a637b096b3b14c2dd16af279ef70',
    ('cdf28a4160e7635b902b9478e1d6c35a32d66d26', 'vpn_sessions.py'): 'e10aa7f5963e530b5d17ac615a94aeaee7abebe69221fe6689746b92c3149e47'}


def fetch(name,rev=REV):
    data=sp.check_output(['curl','-q','-fsS','--max-time','35','--retry','2',
        f'https://raw.githubusercontent.com/viuwsiw/LastVN/{rev}/portal/{name}'])
    if hashlib.sha256(data).hexdigest()!=HASHES[rev,name]:
        raise ValueError('CHECKSUM '+name)
    return data.decode()


def upgrade(name,source):
    new=fetch(name)
    if source==new or not source and (BASE,name) not in HASHES:
        return new
    if (BASE,name) not in HASHES:
        raise ValueError('CUSTOM '+name)
    old=fetch(name,BASE)
    if old==source:
        return new
    if name!='telegram_bot.py':
        raise ValueError('CUSTOM '+name)
    a,b=old.splitlines(True),new.splitlines(True)
    for group in difflib.SequenceMatcher(None,a,b,autojunk=False).get_grouped_opcodes(2):
        before=''.join(a[group[0][1]:group[-1][2]])
        after=''.join(b[group[0][3]:group[-1][4]])
        if source.count(before)!=1:
            raise ValueError('CUSTOM BOT line '+str(group[0][1]))
        source=source.replace(before,after)
    return source


def meter(source):
    if '# LastVN opt-in counts v1' in source:
        return source
    start='async def serve():\n'
    upload='    async def upload(self, reader, writer'
    if source.count(start)!=1 or source.count(upload)!=1:
        raise ValueError('CUSTOM METER')
    left,right=source.split(upload)
    loop='        while chunk := await reader.read('
    body,tail=right.split(start)
    if body.count(loop)!=1 or body.count('            writer.write(chunk)')!=1:
        raise ValueError('CUSTOM UPLOAD')
    body=body.replace(loop,'        first_packet = True\n'+loop)
    body=body.replace('            writer.write(chunk)',"""            writer.write(chunk)
            if first_packet:
                first_packet = False
                if self.name in _lv_domains.allowed:
                    _lv_domains.count(self.name, chunk)""")
    # Keep the DynamicUser service independent of portal permissions and PYTHONPATH.
    hook="""# LastVN opt-in counts v1
import types as _lv_types
_lv_domains = _lv_types.ModuleType('domain_meter')
exec(%r, _lv_domains.__dict__)

""" % fetch('domain_meter.py')
    return left+upload+body+hook+start+'    _lv_domains.renew()\n'+tail


def write(path,body):
    path.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        f=Path(tmp)/'new'
        f.write_text(body)
        if path.exists():
            st=path.stat()
            os.chown(f,st.st_uid,st.st_gid)
            f.chmod(st.st_mode&0o777)
        else:
            f.chmod(0o644)
        f.replace(path)


def restart(domains):
    if domains:
        sp.run(['systemctl','daemon-reload'],check=True)
        if TMP.exists():
            sp.run(['systemd-tmpfiles','--create',str(TMP)],check=True)
        services=['lastvn-portal','lastos-limits']
    else:
        services=['lastvn-data','lastvn-portal']
    sp.run(['systemctl','restart',*services],check=True)
    for _ in range(30):
        time.sleep(1)
        if (Path('/run/lastvn-portal/http.sock').is_socket()
            and (not domains or Path('/run/lastos-limits/control.sock').is_socket())
            and (not domains or not DROP.exists() or Path('/run/lastvn-live/events').is_socket())
            and sp.run(['systemctl','is-active','--quiet',*services]).returncode==0
            and all(sp.check_output(['systemctl','is-active',s],text=True).strip()=='active' for s in services)):
            return
    raise RuntimeError('NOT_READY')


def apply(domains):
    if domains:
        if not (APP/'domain_stats.py').exists() or 'domain_stats.start(a)' not in (APP/'telegram_bot.py').read_text():
            sys.exit('INSTALL_UI_FIRST')
        changes={METER:meter(METER.read_text()),
                 TMP:'d /run/lastvn-live 0711 lastvn-portal lastvn-portal -\n',
                 DROP:'[Service]\nReadWritePaths=/run/lastvn-live\n'}
        for p in (TMP,DROP):
            if p.exists() and p.read_text()!=changes[p]:
                sys.exit('CUSTOM '+str(p))
    else:
        changes={}
        for name in ('live_admin.py','domain_stats.py','vpn_sessions.py','telegram_bot.py'):
            p=APP/name
            changes[p]=upgrade(name,p.read_text() if p.exists() else '')
    for p,s in changes.items():
        if p.is_symlink() or p.parent.is_symlink() or (p.exists() and p.stat().st_uid):
            sys.exit('UNSAFE '+str(p))
        if p.suffix=='.py' or p==METER:
            compile(s,str(p),'exec')
    changes={p:s for p,s in changes.items() if not p.exists() or p.read_text()!=s}
    if changes:
        backup=Path(tempfile.mkdtemp(dir='/root',prefix='lastvn-live-'))
        print('BACKUP',backup,flush=True)
        for p in changes:
            if p.exists():
                shutil.copy2(p,backup/p.name)
        try:
            for p,s in changes.items():
                write(p,s)
            restart(domains)
        except BaseException:
            for p in changes:
                old=backup/p.name
                if old.exists():
                    write(p,old.read_text())
                else:
                    p.unlink(missing_ok=True)
            restart(domains)
            raise
    print('DOMAIN_HOOK_INSTALLED' if domains else 'LIVE_ADMIN_INSTALLED')


if __name__=='__main__':
    if sys.argv[1:] not in (['apply'],['domains']) or os.geteuid() or not Path('/etc/lastvn-central-de').is_file():
        sys.exit('DE root: apply | domains')
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        apply(sys.argv[1]=='domains')
