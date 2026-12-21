"""Update just the deployed email prompts and their CSP hash."""
import base64, hashlib, os, re, shutil, tempfile
from pathlib import Path

HINT='<br><strong>Нет письма? Проверьте папку «Спам».</strong>'
EDITS=[
 ('Введите действующий пароль и адрес для получения кода.', 'Введите пароль и адрес почты для получения кода.'+HINT),
 ('Введите логин или подтверждённый адрес почты. На привязанную почту придёт код.', 'Введите логин или почту. Код придёт на привязанный адрес.'+HINT),
 ('Код действует 10 минут. Проверьте также папку «Спам».', 'Код действует 10 минут.'+HINT),
]

def update(js):
    for old,new in EDITS:
        if js.count(old)!=1:
            raise ValueError('UNKNOWN_AUTH_VERSION')
        js=js.replace(old,new)
    return js

def digest(js):
    return 'sha256-'+base64.b64encode(hashlib.sha256(js.encode()).digest()).decode()

def patch(page):
    if page.count(HINT)==3:
        return page
    script,=[s for s in re.findall(r'<script>(.*?)</script>',page,re.S) if EDITS[0][0] in s]
    new=update(script)
    if page.count(digest(script))!=1:
        raise ValueError('UNKNOWN_CSP')
    return page.replace(script,new,1).replace(digest(script),digest(new),1)

if __name__=='__main__':
    path=Path('/opt/lastvn-portal/index.html')
    if path.is_symlink(): raise SystemExit('SYMLINK')
    raw=path.read_bytes()
    result=patch(raw.decode()).encode()
    if raw!=result:
        backup=Path(tempfile.mkdtemp(prefix='lastvn-hint-',dir='/root'))/'index.html'
        shutil.copy2(path,backup)
        print('BACKUP',backup)
        stat=path.stat()
        with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
            f.write(result)
            os.fchown(f.fileno(),stat.st_uid,stat.st_gid)
            os.fchmod(f.fileno(),stat.st_mode & 0o777)
        if path.read_bytes()!=raw:
            Path(f.name).unlink()
            raise SystemExit('PAGE_CHANGED')
        os.replace(f.name,path)
    print('MAIL_HINT_OK')
