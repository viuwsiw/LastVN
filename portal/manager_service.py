"""Root-owned helper. Only a fixed LastOS argv after a private, single-use approval."""
import json
from pathlib import Path
import pwd
import re
import secrets
import socket
import struct
import subprocess
import time
from manager import NAME, ref
from telegram_bot import ADMIN, owner, call

TOKENS = Path('/usr/local/etc/xray/lastvn.tokens')
REVOKED = Path('/etc/lastos-revoked.json')
POLICY = Path('/etc/lastos-limits.json')
HQ = Path('/etc/lastvn-hq.json')
ADMIN_CLI = '/usr/local/sbin/lastos-admin'
LIMITS = '/usr/local/sbin/lastos-limits'
KEY = Path('/etc/lastvn-telegram/bot.token')
pending = None


def state():
    users = dict(line.split() for line in TOKENS.read_text().splitlines() if line.strip())
    if REVOKED.exists():
        for name in json.loads(REVOKED.read_text()):
            users.setdefault(name,'')
    return users


def plan(args):
    op, name, *tail = args
    if not NAME.fullmatch(name) or name.lower()==ADMIN:
        raise ValueError
    users = state()
    old = users.get(name)
    if op=='add':
        if tail or old is not None:
            raise ValueError
    elif not tail or old is None or tail.pop(0)!=ref(name,dict(token=old)):
        raise ValueError
    if op=='set':
        q,r = tail
        if not old or type(q)!=int or type(r)!=int or not (0<=q<=1000000 and 0<=r<=10000):
            raise ValueError
        desc = f'Общая квота · {q} ГиБ\nСкорость · {r} Мбит/с\n0 означает безлимит'
        return [LIMITS,'set',name,str(q),str(r)],desc
    labels = {'add':'Создать пользователя без личных лимитов','delete':'Удалить VPN-пользователя и его ключ. Кабинет на сайте сохранится.',
              'revoke':'Отключить ключ, сохранив логин','reissue':'Выпустить новый ключ. Кабинет потребует повторной привязки подписки.'}
    if op not in labels or tail or (op=='reissue' and old!='') or (op=='revoke' and not old):
        raise ValueError
    if op in ('add','reissue') and HQ.exists():
        cfg = json.loads(HQ.read_text())
        count = sum(not i.get('blocked') for i in json.loads(POLICY.read_text()).values())
        floor = 1 if cfg.get('scheduler') in ('demand','smart') else cfg['cir']
        if (count+1)*floor*(2 if cfg['shared'] else 1)>cfg['pool']:
            raise OverflowError
    return [ADMIN_CLI,op,name],labels[op]


def process(req):
    global pending
    uid,op,*tail = req
    if type(uid)!=int or uid!=owner():
        raise ValueError
    if op not in ('ok','cancel'):
        argv,desc = plan([op,*tail])
        nonce = secrets.token_hex(16)
        call(KEY.read_text().strip(),'sendMessage',chat_id=uid,protect_content=True,
             text=f'LastOS · {argv[2]}\n{desc}\n\nПодтвердите в течение 2 минут.',
             reply_markup={'inline_keyboard':[[dict(text='Подтвердить',callback_data='m:ok:'+nonce),
                                                dict(text='Отмена',callback_data='m:cancel:'+nonce)]]})
        pending = (uid,nonce,time.monotonic()+120,[op,*tail])
        return None
    if not pending or pending[0]!=uid or tail!=[pending[1]] or time.monotonic()>pending[2]:
        return dict(text='Подтверждение устарело или уже использовано.')
    args = pending[3]
    pending = None
    if op=='cancel':
        return dict(text='Отменено.')
    argv,_ = plan(args)
    verb,name = args[:2]
    print('LastOS operation',uid,verb,name,flush=True)
    proc = subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    if proc.returncode:
        return dict(text='LastOS вернула ошибку. Проверьте состояние в консоли перед повтором.')
    result = dict(text=name+' · '+{'set':'Лимиты обновлены','delete':'VPN-пользователь удалён','revoke':'Ключ отозван',
                                 'add':'Пользователь создан','reissue':'Новый ключ выпущен'}[verb])
    if verb in ('add','reissue'):
        token = state()[name]
        if not re.fullmatch('[a-f0-9]{32}',token):
            raise ValueError
        result['link'] = token
    return result


def serve(listener,once=False):
    allowed = pwd.getpwnam('lastvn-portal').pw_uid
    while True:
        conn,_ = listener.accept()
        with conn:
            conn.settimeout(4)
            if struct.unpack('3i',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]!=allowed:
                continue
            try:
                line = conn.makefile('rb').readline(512)
                result = process(json.loads(line))
            except OverflowError:
                result = dict(text='Недостаточно гарантированной полосы в пуле QoS для ещё одного пользователя.')
            except (TypeError,ValueError):
                result = dict(text='Проверьте запись и лимиты. Допустимо 0–1000000 ГиБ и 0–10000 Мбит/с.')
            except Exception as exc:
                print('Manager error',type(exc).__name__,flush=True)
                result = dict(text='Ошибка управления. Проверьте состояние в LastOS.')
            try:
                conn.sendall(json.dumps(result).encode()+b'\n')
            except OSError:
                pass
        if once:
            return


if __name__=='__main__':
    serve(socket.socket(fileno=3))
