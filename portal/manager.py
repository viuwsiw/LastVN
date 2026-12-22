"""Private LastOS menus. No privileged operations in the web process."""
import hashlib
import json
import re
import secrets
import socket
import time

SOCKET = '/run/lastvn-manager.sock'
waiting = {}
MENU = [('‹ Пользователи','m:list'),('Админ-панель','live')]
NAME = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}')


def ref(name, item):
    return hashlib.sha256((name+'\0'+item['token']).encode()).hexdigest()[:24]


def request(uid, *args):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(135)
        s.connect(SOCKET)
        s.sendall(json.dumps([uid,*args]).encode()+b'\n')
        line = s.makefile('rb').readline(2048)
        return json.loads(line)


def menu(a, uid, action, callback):
    pending = waiting.pop(uid,None)
    if action in ('/admin','/start admin'):
        action = 'm:list'
    elif not callback:
        if action.startswith('/') or not pending:
            return
        expires, mode, key = pending
        if expires < time.monotonic():
            return 'Время ввода истекло.',[MENU]
        action, value = 'm:'+mode+':'+key, action
    elif not action.startswith('m:'):
        return
    else:
        value = None
    if action=='m:list':
        action='m:list:0'
    parts = action.split(':')
    op = parts[1]
    key = parts[2] if len(parts)==3 else ''
    if op in ('sessions','devices','history') and callback and re.fullmatch(r'[0-9]{1,6}',key):
        import vpn_sessions
        return vpn_sessions.report(int(key), op)
    data = a.catalog()
    if op=='list':
        page = int(key) if key.isdigit() else 0
        names = sorted(data,key=str.casefold)
        page = min(page,max(0,(len(names)-1)//8))
        rows = [[('Задать логин','m:new'),('Случайный логин','m:auto')]]
        for name in names[8*page:8*page+8]:
            item = data[name]
            label = '🟢 ' if item['active'] else '🟠 ' if item['token'] else '⚪ '
            rows.append([(label+name,'m:view:'+ref(name,item))])
        nav = []
        if page: nav.append(('← Назад','m:list:'+str(page-1)))
        if len(names)>8*(page+1): nav.append(('Далее →','m:list:'+str(page+1)))
        if nav: rows.append(nav)
        return f'LastOS · Пользователи ({len(names)})\n🟢 Доступ  🟠 Отключён  ⚪ Ключ отозван\nСтраница {page+1} из {max(1,(len(names)+7)//8)}',rows+[[('‹ Админ-панель','live'),('🌐 Сайт','web')]]
    if op=='new':
        waiting[uid]=(time.monotonic()+120,'add','')
        return 'Введите логин латиницей. Можно использовать цифры, точку, дефис и подчёркивание. До 64 символов.',[[('Отмена','m:list')]]
    if op in ('auto','add'):
        name = 'vn_'+secrets.token_hex(4) if op=='auto' else value
        if not name or not NAME.fullmatch(name) or name in data:
            return 'Логин занят или неверный формат.',[[('Повторить','m:new')],MENU]
        args = ['add',name]
    elif op in ('ok','cancel'):
        args = [op,key]
    else:
        name = next((n for n,i in data.items() if ref(n,i)==key),None)
        if not name:
            return 'Запись изменилась. Выберите пользователя заново.',[MENU]
        item = data[name]
        if name.lower()=='mama_test' or not NAME.fullmatch(name):
            return 'Эта запись защищена от изменений в боте.',[MENU]
        if op=='view':
            rows = []
            text = 'LastOS · '+name
            if item['token']:
                quota = str(item['quota']//2**30)+' ГиБ' if item['quota'] else 'безлимит'
                rate = str(item['rate'])+' Мбит/с' if item['rate'] else 'без ограничения'
                text += f"\nСкачано {item['used']/2**30:.2f} ГиБ\nКвота · {quota}\nСкорость · {rate}"
                if item['active']:
                    rows.append([('🔗 Ссылка','m:link:'+key),('Лимиты','m:limit:'+key)])

            else:
                text+='\nКлюч отозван'
                rows.append([('🔑 Выпустить новый ключ','m:reissue:'+key)])
            return text,rows+[[('Управление доступом','m:access:'+key)],MENU]
        if op=='access':
            rows = [[('Отозвать ключ','m:revoke:'+key)]] if item['token'] else []
            return 'Управление доступом · '+name, rows+[[('Удалить пользователя','m:delete:'+key)],[('‹ К пользователю','m:view:'+key)]]
        if op=='link' and item['active']:
            return name+' · Личная подписка\n'+a.SUB+item['token'],[[('← К пользователю','m:view:'+key)],MENU]
        if op=='limit':
            waiting[uid]=(time.monotonic()+120,'set',key)
            return name+' · Введите общую квоту в ГиБ и скорость в каждом направлении в Мбит/с через пробел.\nНапример, 100 1500. Ноль снимает соответствующий лимит.',[[('Отмена','m:view:'+key)]]
        if op=='set':
            if not value or not re.fullmatch(r'[0-9]{1,7} +[0-9]{1,5}',value):
                return 'Нужны два целых числа.',[[('Повторить','m:limit:'+key)],MENU]
            args = [op,name,key,*map(int,value.split())]
        elif op in ('revoke','delete','reissue'):
            args = [op,name,key]
        else:
            return 'Команда устарела.',[MENU]
    try:
        result = request(uid,*args)
        if result is None:  # confirmation sent directly by the helper
            return None, []
        text = result['text']
        if result.get('link'):
            text += '\n'+a.SUB+result['link']
        return text,[MENU]
    except (OSError,ValueError,KeyError):
        return 'Нет ответа от LastOS. Проверьте состояние пользователя перед повтором.',[MENU]
