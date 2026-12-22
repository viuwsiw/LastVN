"""Install linked bot approvals on the DE portal, including the policy prerequisite."""
import base64, difflib, fcntl, hashlib, os, re, subprocess as sp, time, types
from pathlib import Path
APP=Path('/opt/lastvn-portal')
OLD='0b68b8451bd09a8561eb49e0e07997689de0983a'
NEW='c963b436dcc7f94ffb0e778e855b02d452eed047'
HASHES={('0b68b8451bd09a8561eb49e0e07997689de0983a', 'portal.py'): 'a7de53e4082eb3c1fee89602da7dc23323af0987ea484d75f8cc33d44934eea7', ('0b68b8451bd09a8561eb49e0e07997689de0983a', 'telegram_bot.py'): '5692e5890d4aabd62c44d4127ef5f7a29d65fdfd0b5856c733aa0f7858940250', ('0b68b8451bd09a8561eb49e0e07997689de0983a', 'vpn_sessions_update.py'): '77e85471d367369b03130ead6893307bdc2cb5cd0e9f7bd5a8e80f3071d02821', ('c963b436dcc7f94ffb0e778e855b02d452eed047', 'portal.py'): 'ece8a38dfd5d0b4300f429027c3f9f753b42d494939ae042056a0682ee88b7dc', ('c963b436dcc7f94ffb0e778e855b02d452eed047', 'telegram_bot.py'): '6f42edd39001875a259bc9efe4cc864894f8a637b096b3b14c2dd16af279ef70', ('c963b436dcc7f94ffb0e778e855b02d452eed047', 'bot_approval.py'): '3b60cec7ff2616e56f693cfeace1658f057bcacd20d5297ae16325df712d0527', ('c963b436dcc7f94ffb0e778e855b02d452eed047', 'ui.js'): 'e1974e6a16d832c4bcfbfc7417095676d5ccb6cba4fb390adacdd84649bca4bc', ('c963b436dcc7f94ffb0e778e855b02d452eed047', 'policy_ui.py'): '120c22040fd522f159e1936d4b9cbc03c4a3c4eb1548a0802f57707e588f0163'}


def fetch(rev,name):
    url=f'https://raw.githubusercontent.com/viuwsiw/LastVN/{rev}/portal/{name}'
    data=sp.check_output(['curl','-q','-fsSL','--proto','=https','--proto-redir','=https','--max-time','60',url])
    if hashlib.sha256(data).hexdigest()!=HASHES[rev,name]:
        raise ValueError('CHECKSUM '+name)
    return data.decode()


def load(rev,name):
    module=types.ModuleType(name)
    exec(compile(fetch(rev,name),name,'exec'),module.__dict__)
    return module


def update_source(name,current):
    target=fetch(NEW,name)
    if current==target:
        return target
    before=fetch(OLD,name)
    if current==before:
        return target
    a,b=before.splitlines(True),target.splitlines(True)
    for group in difflib.SequenceMatcher(None,a,b,autojunk=False).get_grouped_opcodes(2):
        old=''.join(a[group[0][1]:group[-1][2]])
        new=''.join(b[group[0][3]:group[-1][4]])
        if current.count(old)!=1:
            raise ValueError('CUSTOM_'+name+' line '+str(group[0][1]))
        current=current.replace(old,new)
    return current


def page(html):
    if 'approval_begin' in html:
        return html
    app,=[s for s in re.findall('<script>(.*?)</script>',html,re.S) if "const modal=document.querySelector('#panel')" in s]
    first=app.index("const modal=document.querySelector('#panel')")
    end=app.index("route();",app.index("window.addEventListener('hashchange',route);"))+len('route();')
    shared=app[app.index("const nodes=document.querySelector('.nodes')"):app.index('async function route(){')]
    ui=load(NEW,'policy_ui.py')
    updated=app[:first]+ui.script(fetch(NEW,'ui.js').replace('/*PUBLIC_UI*/',shared)).rstrip()+app[end:]
    def digest(s):
        return "'sha256-"+base64.b64encode(hashlib.sha256(s.encode()).digest()).decode()+"'"
    if digest(app) not in html or 'name="policy"' not in updated:
        raise ValueError('UNKNOWN_PAGE')
    return (html.replace(digest(app),digest(updated)).replace(app,updated)
            .replace('Доступ по приглашению','Для действующих пользователей')
            .replace('href="#register">Получить доступ','href="#account">Войти в кабинет')
            .replace('Попросите участника LastVN подать заявку через Telegram. После одобрения откройте приглашение в течение 24 часов.',
                     'Регистрация закрыта. Для входа используйте пароль или ранее привязанный Telegram.'))


def apply():
    installer=load(OLD,'vpn_sessions_update.py')
    full=not (APP/'policy.html').is_file() or not (APP/'vpn_sessions.py').is_file()
    files=installer.prepare() if full else {}
    for name in ('portal.py','telegram_bot.py','index.html','bot_approval.py'):
        p=APP/name
        if p.is_symlink() or (p.exists() and p.stat().st_uid):
            raise ValueError('UNSAFE_FILE')
        current=files[p] if p in files else p.read_text() if p.exists() else ''
        if name=='bot_approval.py':
            target=fetch(NEW,name)
            if current and current!=target:
                raise ValueError('CUSTOM_APPROVAL')
        elif name=='index.html':
            target=page(current)
        else:
            target=update_source(name,current)
        if name.endswith('.py'):
            compile(target,name,'exec')
        if current!=target:
            files[p]=target
    if not files:
        print('ALREADY_INSTALLED')
        return
    installer.prepare=lambda: files
    if full:
        installer.apply()
    else:
        import tempfile,shutil
        backup=Path(tempfile.mkdtemp(dir='/root',prefix='lastvn-login-'))
        print('BACKUP',backup,flush=True)
        for p in files:
            if p.exists():
                shutil.copy2(p,backup/p.name)
        restart=['systemctl','restart','lastvn-portal']
        try:
            for p,body in files.items():
                installer.write(p,body)
            sp.run(restart,check=True)
            for _ in range(40):
                time.sleep(.5)
                if Path('/run/lastvn-portal/http.sock').is_socket():
                    sp.run(['systemctl','is-active','--quiet','lastvn-portal'],check=True)
                    break
            else:
                raise RuntimeError('PORTAL_NOT_READY')
        except BaseException:
            for p in files:
                old=backup/p.name
                if old.exists():
                    installer.write(p,old.read_text())
                else:
                    p.unlink(missing_ok=True)
            sp.run(restart,check=True)
            raise
    print('LINKED_BOT_LOGIN_OK')


if __name__=='__main__':
    if os.geteuid() or not Path('/etc/lastvn-central-de').is_file():
        raise SystemExit('DE_ROOT_REQUIRED')
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        apply()
