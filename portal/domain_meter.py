"""Optional local VLESS destination counters. No payload inspection or blocking I/O."""
import asyncio
import json
import re
import socket
import time

channel=None
allowed={}
deadline=0


def renew():
    global channel,allowed,deadline
    try:
        if channel is None:
            channel=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET)
            channel.setblocking(False)
            channel.connect('/run/lastvn-live/events')
        for _ in range(4):
            try:
                data=channel.recv(65536)
            except BlockingIOError:
                break
            if not data:
                raise ConnectionError
            allowed=json.loads(data)
            deadline=time.monotonic()+5
    except Exception:
        allowed={}
        if channel:
            channel.close()
        channel=None
    asyncio.get_running_loop().call_later(1,renew)


def destination(data):
    # VLESS v0, TCP or UDP, domain address only. Skip IP, multiplex and incomplete headers.
    if len(data)<23 or data[0]!=0:
        return
    offset=18+data[17]
    if len(data)<offset+5 or data[offset] not in (1,2) or data[offset+3]!=2:
        return
    size=data[offset+4]
    start=offset+5
    if len(data)<start+size:
        return
    host=data[start:start+size].decode('ascii').lower().rstrip('.')
    if len(host)<=253 and re.fullmatch(r'(?:[a-z0-9-]{1,63}\.)+[a-z][a-z0-9-]{0,62}',host):
        return host


def count(name,data):
    try:
        ticket,until=allowed[name]
        if time.monotonic()>=min(deadline,until):
            return
        host=destination(data)
        if host:
            channel.send(f'{name} {ticket} {host}'.encode())
    except Exception:
        pass
