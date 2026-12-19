"""One-hour opt-in diagnostics. Counts live in portal RAM, never in the database."""
from collections import Counter
from contextlib import closing
from pathlib import Path
import json
import re
import secrets
import socket
import struct
import threading
import time

import manager

SOCK=Path('/run/lastvn-live/events')
lock=threading.Lock()
grants={}
online=False


def preference(a,db,uid,action):
    back=[[('‹ Мой аккаунт','account')]]
    row=db.execute('SELECT name,binding FROM telegram JOIN users USING(name) WHERE uid=?',(uid,)).fetchone()
    with lock:
        if action=='privacy_off':
            for n in list(grants):
                if grants[n][0]==uid:
                    del grants[n]
            return 'Сбор выключен. Счётчики очищены.',back
        if not row:
            return 'Нет привязанного аккаунта.',back
        name,binding=row
        item=a.catalog().get(name)
        if not item or not item['active'] or binding!=a.digest(item['token']):
            return 'Нет активной привязанной подписки.',back
        if not online:
            return 'Статистика доменов недоступна. Сбор выключен.',back
        enable='privacy_on:'+manager.ref(name,item)
        if action==enable:
            grants[name]=(uid,binding,time.monotonic()+3600,secrets.token_hex(12),Counter())
        active=name in grants and grants[name][:2]==(uid,binding)
        text=(f'Приватность VPN · {name}\n\nАдминистратор увидит в Telegram ваш логин, домены и число подключений всех устройств подписки, включая фоновые. '
              'Пути страниц и содержимое не сохраняются. Счётчики удаляются через час или при отключении. Уже отправленные сведения могут остаться в чате.')
        if active:
            return text+'\n\n🟢 Включено',[[('Выключить и очистить','privacy_off')]]+back
        return text+'\n\n⚪ Выключено',[[('Согласен, включить на час',enable)]]+back


def report(a,key):
    result=next(((n,i) for n,i in a.catalog().items() if manager.ref(n,i)==key),None)
    if not result:
        return 'Аккаунт изменился.',[[('‹ Пользователи','m:list')]]
    name,item=result
    lines=[f'🌐  {name}  ·  Топ доменов','Подключения с начала диагностики, включая фоновые','']
    with lock:
        grant=grants.get(name)
        if not online:
            lines.append('Источник данных отключён.')
        elif not grant or not item['active'] or grant[1]!=a.digest(item['token']) or grant[2]<=time.monotonic():
            lines.append('Пользователь не включил диагностику.')
        else:
            top=grant[4].most_common(10)
            lines.extend(f'{i}.  {host}   ·   {count}' for i,(host,count) in enumerate(top,1))
            if not top:
                lines.append('Пока нет подключений с именем домена.')
            lines.append('\nДоступно ещё %d мин.' % ((grant[2]-time.monotonic()+59)//60))
    return '\n'.join(lines),[[('‹ Аккаунт','m:view:'+key)]]


def permissions(a):
    with lock:
        if not grants:
            return {}
        catalog=a.catalog()
        with closing(a.connect()) as db:
            for n,(uid,binding,until,_,_) in list(grants.items()):
                item=catalog.get(n)
                if (until<=time.monotonic() or not item or not item['active'] or binding!=a.digest(item['token'])
                    or not db.execute('SELECT 1 FROM telegram JOIN users USING(name) WHERE name=? AND uid=? AND binding=?',
                                      (n,uid,binding)).fetchone()):
                    del grants[n]
        return {n:[g[3],g[2]] for n,g in grants.items()}


def listen(a):
    global online
    with socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as server:
        SOCK.unlink(missing_ok=True)
        server.bind(str(SOCK))
        SOCK.chmod(0o622)
        server.listen(4)
        while True:
            try:
                with server.accept()[0] as peer:
                    uid=struct.unpack('3i',peer.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]
                    if uid!=Path('/run/lastos-limits').stat().st_uid:
                        continue
                    peer.settimeout(1)
                    online=True
                    deadline=0
                    while True:
                        if time.monotonic()>=deadline:
                            peer.sendall(json.dumps(permissions(a)).encode())
                            deadline=time.monotonic()+2
                        try:
                            packet=peer.recv(512)
                        except TimeoutError:
                            continue
                        if not packet:
                            break
                        name,ticket,host=packet.decode('ascii').split()
                        with lock:
                            grant=grants.get(name)
                            if (grant and grant[3]==ticket and grant[2]>time.monotonic()
                                and re.fullmatch('[a-z0-9.-]{3,253}',host)
                                and (len(grant[4])<2048 or host in grant[4])):
                                grant[4][host]+=1
            except Exception as exc:
                print('Domain stats',type(exc).__name__,flush=True)
            finally:
                online=False
                with lock:
                    grants.clear()


def start(a):
    if SOCK.parent.is_dir():
        threading.Thread(target=listen,args=(a,),daemon=True).start()
