"""Install subscription activation on linked-only DE portals."""
import base64
import fcntl
import hashlib
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import sys
import tempfile
import time

APP=Path('/opt/lastvn-portal')
PATCH={'portal.py': [('        '
                "'''+tg.schema+bot_approval.SCHEMA+visits.SCHEMA+oidc_login.SCHEMA+invitations.SCHEMA+risk.SCHEMA+'''\n"
                '        CREATE TRIGGER IF NOT EXISTS session_cleanup AFTER DELETE ON sessions\n',
                '        '
                "'''+tg.schema+bot_approval.SCHEMA+visits.SCHEMA+oidc_login.SCHEMA+invitations.SCHEMA+risk.SCHEMA+'''\n"
                '        BEGIN IMMEDIATE;\n'
                '        CREATE TABLE IF NOT EXISTS first_access_v1(name TEXT PRIMARY KEY);\n'
                '        INSERT OR IGNORE INTO first_access_v1\n'
                "          SELECT name FROM users WHERE lower(name) NOT IN ('mama_test','monsero_20')\n"
                "          AND binding IS NOT NULL AND NOT EXISTS(SELECT 1 FROM first_access_v1 WHERE name='');\n"
                "        INSERT OR IGNORE INTO first_access_v1 VALUES('');\n"
                '        CREATE TRIGGER IF NOT EXISTS finish_first_access AFTER UPDATE OF pw,binding ON users\n'
                '        BEGIN DELETE FROM first_access_v1 WHERE name=OLD.name; END;\n'
                '        CREATE TRIGGER IF NOT EXISTS clear_first_access AFTER DELETE ON users\n'
                '        BEGIN DELETE FROM first_access_v1 WHERE name=OLD.name; END;\n'
                '        COMMIT;\n'
                '        CREATE TRIGGER IF NOT EXISTS session_cleanup AFTER DELETE ON sessions\n'),
               ("    op = form.get('op','')\n"
                "    check(op not in ('register','tgregister','activate','tglogin','telegram_begin'),'Регистрация "
                "закрыта. Обновите страницу для входа.')\n"
                '    if PUBLIC_ONLY:\n',
                "    op = form.get('op','')\n"
                "    check(op not in ('register','tgregister','tglogin','telegram_begin'),'Регистрация закрыта. "
                "Обновите страницу для входа.')\n"
                '    if PUBLIC_ONLY:\n'),
               ("        user = db.execute('SELECT * FROM users WHERE name=?',(name,)).fetchone()\n"
                "    if op in ('login','change'):\n",
                "        user = db.execute('SELECT * FROM users WHERE name=?',(name,)).fetchone()\n"
                "    if op=='activate' or (op=='login' and pw=='1111'):\n"
                "        throttle(db,'first-access:'+ip,15,300)\n"
                "        check(not by_email and pw=='1111' and name.casefold() not in ('mama_test','monsero_20'))\n"
                "        if op=='login':\n"
                '            # No account lookup result, session or subscription is disclosed here.\n'
                "            return {'screen':'activate'},None\n"
                "        proof=form.get('link','').strip().encode()\n"
                '        def verify_subscription():\n'
                '            item=catalog().get(name)\n'
                "            check(item and item.get('active') and item.get('token') and any(\n"
                "                hmac.compare_digest(proof,(base+item['token']).encode()) for base in "
                '(SUB,LEGACY_SUB)))\n'
                "            return digest(item['token'])\n"
                '        binding=verify_subscription()\n'
                "        salt,hashed=new_password(form.get('next',''))\n"
                '        with db:\n'
                "            db.execute('BEGIN IMMEDIATE')\n"
                '            check(verify_subscription()==binding)\n'
                "            current=db.execute('SELECT binding,mail FROM users WHERE name=?',(name,)).fetchone()\n"
                "            linked=db.execute('SELECT 1 FROM telegram WHERE name=?',(name,)).fetchone()\n"
                '            if current:\n'
                "                check(current['binding']==binding and db.execute(\n"
                "                    'SELECT 1 FROM first_access_v1 WHERE name=?',(name,)).fetchone())\n"
                "                check(not current['mail'] and not linked,\n"
                "                      'У аккаунта уже есть привязка. Войдите через Telegram или восстановите пароль "
                "по почте.')\n"
                "                db.execute('UPDATE users SET salt=?,pw=? WHERE name=?',(salt,hashed,name))\n"
                '            else:\n'
                '                check(not linked)\n'
                "                db.execute('INSERT INTO users(name,salt,pw,binding) "
                "VALUES(?,?,?,?)',(name,salt,hashed,binding))\n"
                '            revoke_sessions(db,name)\n'
                "            db.execute('DELETE FROM challenges WHERE name=?',(name,))\n"
                "            db.execute('DELETE FROM sessions WHERE id=?',(sid,))\n"
                '            return session(db,name)\n'
                "    if op in ('login','change'):\n"),
               ("            op=data.get('op')\n"
                "            if op=='login':\n"
                "                check(data.pop('policy',None)=='read-v1','Отметьте ознакомление с политикой обработки "
                "данных.')\n",
                "            op=data.get('op')\n"
                "            if op in ('login','activate'):\n"
                "                check(data.pop('policy',None)=='read-v1','Отметьте ознакомление с политикой обработки "
                "данных.')\n")],
 'ui.js': [('const labels={\n'
            " login:['Личный кабинет','Введите логин или почту. Для входа через Telegram нужна привязка к этому "
            "аккаунту.'],\n",
            'const labels={\n'
            " activate:['Первый вход','Вставьте личную ссылку подписки LastVN и задайте пароль от 10 символов. Ссылку "
            "никому не отправляйте.'],\n"
            " login:['Личный кабинет','Введите логин или почту. Для входа через Telegram нужна привязка к этому "
            "аккаунту.'],\n"),
           ("  ok='Войти по паролю';links=jump('reset','Забыли пароль?')\n"
            " }else if(['tgbind','tgunlock'].includes(s)){\n",
            "  ok='Войти по паролю';links=jump('reset','Забыли пароль?')\n"
            " }else if(s==='activate'){\n"
            '  fields=field(\'link\',\'Ссылка подписки\',\'password\',\'off\',\'maxlength="256"\')+nextField;\n'
            "  ok='Установить пароль и войти';links=jump('login','Назад')\n"
            " }else if(['tgbind','tgunlock'].includes(s)){\n"),
           ("\n  const form=s==='verify'?{...data,...values}:{op:s,...values};\n  try{\n",
            '\n'
            "  const form=s==='activate'?{...data,...values,op:s}:s==='verify'?{...data,...values}:{op:s,...values};\n"
            '  try{\n'),
           ("   if(r.screen==='verify')expiresAt=Date.now()+600000;\n"
            "   data=r.screen==='verify'?{...form,challenge:r.challenge}:{};\n"
            "   if(r.screen==='profile'||r.screen==='offer'){\n",
            "   if(r.screen==='verify')expiresAt=Date.now()+600000;\n"
            '   '
            "data=r.screen==='activate'?{login:form.login,password:form.password,policy:form.policy}:r.screen==='verify'?{...form,challenge:r.challenge}:{};\n"
            "   if(r.screen==='profile'||r.screen==='offer'){\n")]}


def change(name,text):
    for old,new in PATCH[name]:
        if text.count(new)==1:
            continue
        if text.count(old)!=1:
            raise ValueError('CUSTOM '+name+' '+old[:38])
        text=text.replace(old,new,1)
    return text


def page(html):
    def digest(js):
        return "'sha256-"+base64.b64encode(hashlib.sha256(js.encode()).digest()).decode()+"'"
    app,=[s for s in re.findall('<script>(.*?)</script>',html,re.S) if "const modal=document.querySelector('#panel')" in s]
    if html.count(digest(app))!=1 or 'approval_begin' not in app or 'name="policy"' not in app:
        raise ValueError('Expected linked-only portal')
    new=change('ui.js',app)
    return html.replace(digest(app),digest(new)).replace(app,new)


def write(p,data):
    with tempfile.TemporaryDirectory(dir=p.parent) as tmp:
        f=Path(tmp)/'new'
        f.write_bytes(data)
        st=p.stat()
        os.chown(f,st.st_uid,st.st_gid)
        f.chmod(st.st_mode&0o777)
        f.replace(p)


def restart():
    sp.run(['systemctl','restart','lastvn-portal'],check=True)
    for _ in range(40):
        time.sleep(.5)
        if Path('/run/lastvn-portal/http.sock').is_socket() and sp.run(
                ['systemctl','is-active','--quiet','lastvn-portal']).returncode==0:
            return
    raise RuntimeError('PORTAL_NOT_READY')


def apply():
    api,html=APP/'portal.py',APP/'index.html'
    for p in (api,html):
        if p.is_symlink() or p.stat().st_uid:
            sys.exit('UNSAFE '+p.name)
    source=change('portal.py',api.read_text())
    compile(source,str(api),'exec')
    out={api:source.encode(),html:page(html.read_text()).encode()}
    if all(p.read_bytes()==body for p,body in out.items()):
        print('ALREADY_INSTALLED')
        return
    backup=Path(tempfile.mkdtemp(dir='/root',prefix='lastvn-first-access-'))
    print('BACKUP',backup,flush=True)
    for p in out:
        shutil.copy2(p,backup/p.name)
    try:
        for p,body in out.items():
            write(p,body)
        restart()
    except BaseException:
        for p in out:
            write(p,(backup/p.name).read_bytes())
        restart()
        raise
    print('FIRST_ACCESS_READY')


if __name__=='__main__':
    if sys.argv[1:]!=['apply'] or os.geteuid() or not Path('/etc/lastvn-central-de').is_file():
        sys.exit('DE root: apply')
    with open('/run/lock/lastos-admin.lock','a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        apply()
