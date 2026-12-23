"""One full-config SOCKS inbound, loopback Xray with optional sing-box Hysteria2. No external DNS."""
import asyncio as a
from contextlib import ExitStack
import ipaddress
import json
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile

import conference_lab as conf
import stable_prod
import fleet_lab as fleet
import stream_lab as lab

HOST = lab.HOST


def profile(port, ws, quic):
    settings = dict(hostname=lab.NAME, path='/test', tls_port=ws['settings']['port'],
                    hysteria_port=quic['settings']['port'],
                    hysteria_auth=quic['streamSettings']['hysteriaSettings']['auth'])
    doc = stable_prod.lastvn_stable(ws['settings']['id'], settings)
    doc['inbounds'][0]['port'] = port
    for out, template in zip(doc['outbounds'], (ws, quic)):
        out['settings'].update(address=HOST, id=template['settings']['id'])
        out['streamSettings']['tlsSettings']['certificates'] = template['streamSettings']['tlsSettings']['certificates']
    return doc


def address(name):
    try:
        ip = ipaddress.ip_address(name)
        return bytes([1 if ip.version == 4 else 4]) + ip.packed
    except ValueError:
        return bytes([3, len(name)]) + name.encode('ascii')


async def request(stack, port, cmd, host, dest):
    reader, writer = await a.open_connection(HOST, port)
    stack.callback(writer.close)
    writer.write(bytes([5, 1, 0]))
    if await reader.readexactly(2) != bytes([5, 0]):
        raise ValueError('SOCKS negotiation')
    writer.write(bytes([5, cmd, 0]) + address(host) + dest.to_bytes(2, 'big'))
    answer = await reader.readexactly(10)
    if answer[:4] != bytes([5, 0, 0, 1]):
        raise ValueError('SOCKS reply')
    return reader, writer, int.from_bytes(answer[-2:], 'big')


async def check(stack, port):
    async def source():
        _, _, relay = await request(stack, port, 3, HOST, 0)
        sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        sock.setblocking(False)
        sock.connect((HOST, relay))
        return sock

    cases = {'telemost.yandex.ru': 1, 'zoom.us': 1, **conf.CHECKS, '2001:db8::1': 0}
    loop = a.get_running_loop()
    for mode in ('isolated', 'shared-quic-first', 'shared-ws-first'):
        sock = None if mode == "isolated" else await source()
        mismatches = []
        order = list(cases.items())
        if mode == 'shared-ws-first':
            order.reverse()
        for i, (name, expected) in enumerate(order):
            if mode == 'isolated':
                sock = await source()
            packet = bytes(3) + address(name) + bytes([1, 187, i, 255])
            await loop.sock_sendall(sock, packet)
            data = await a.wait_for(loop.sock_recv(sock, 4096), 3)
            if data[-2] != i or data[-1] not in (0, 1):
                raise ValueError('bad echo')
            if data[-1] != expected:
                mismatches.append(name)
        print(mode, 'mismatches', len(mismatches), '/', len(order), mismatches)
        if mode == 'isolated' and mismatches:
            raise ValueError('isolated routing')
    reader, writer, _ = await request(stack, port, 1, '192.0.2.1', 443)
    writer.write(b'stable')
    if await reader.readexactly(6) != b'stable':
        raise ValueError('TCP echo')
    print('TCP echo OK')


async def gaming_echo(reader, writer):
    try:
        version, count = await reader.readexactly(2)
        if version != 5 or 0 not in await reader.readexactly(count):
            return
        writer.write(bytes([5, 0]))
        header = await reader.readexactly(4)
        if header[:3] != bytes([5, 3, 0]):
            return
        size = {1:4, 4:16}.get(header[3])
        if header[3] == 3:
            size = (await reader.readexactly(1))[0]
        if size:
            await reader.readexactly(size+2)
            await conf.associate(reader, writer, 1)
    finally:
        writer.close()


def gaming_server(root, binary, stack, client, media, sink):
    import hashlib
    import secrets
    password, mask = secrets.token_hex(32), secrets.token_hex(32)
    key = hashlib.sha256(b'pilot\0token').hexdigest()
    link = (f'hysteria2://{password}@92.243.74.67:19461/?sni=lastvn.ru&alpn=h3'
            f'&insecure=0&obfs=salamander&obfs-password={mask}')
    (root/'links.json').write_text(json.dumps({key:[link]}))
    out = stable_prod.stable_media('pilot', 'token', root)
    out['settings'].update(address=HOST, port=media)
    out['streamSettings']['tlsSettings'] = client['outbounds'][1]['streamSettings']['tlsSettings']
    client['outbounds'][1] = out
    hy = dict(type='hysteria2', listen=HOST, listen_port=media,
              users=[dict(name='pilot',password=password)], obfs=dict(type='salamander',password=mask),
              tls=dict(enabled=True, alpn=['h3'],certificate_path=str(root/'cert.pem'),key_path=str(root/'key.pem')))
    config = dict(inbounds=[hy],outbounds=[dict(type='socks',server=HOST,server_port=sink,version='5')])
    path = root/'sing.json'
    path.write_text(json.dumps(config))
    lab.start(stack, [binary,'run','-c',str(path)],root)


async def main(xray, nginx, sing=None):
    with ExitStack() as stack:
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        (root/'logs').mkdir()
        sp.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                '-subj', '/CN='+lab.NAME, '-addext', 'subjectAltName=DNS:'+lab.NAME,
                '-keyout', root/'key.pem', '-out', root/'cert.pem'], check=True, stderr=sp.DEVNULL)
        web, backend, media, entry = [lab.port() for _ in range(4)]
        lab.nginx_config(root, web, backend)
        lab.start(stack, [nginx, '-p', str(root)+'/', '-c', 'ng.conf'], root)
        ins, sinks, outs = [], [], []
        for i, (kind, front, listen) in enumerate([('ws', web, backend), ('hysteria', media, media)]):
            handler = gaming_echo if sing and i else lambda r, w, route=i: fleet.echo(r, w, route)
            service = await a.start_server(handler, HOST, 0)
            stack.callback(service.close)
            cfg = lab.config(root, kind, [front], web, service.sockets[0].getsockname()[1], listen, entry, [])
            ins.append(dict(cfg['inbounds'][1], tag=kind))
            sinks.append(dict(cfg['outbounds'][2], tag=kind))
            outs.append(dict(cfg['outbounds'][1], tag=kind))
        server = dict(inbounds=ins, outbounds=sinks, routing=dict(rules=[
            dict(inboundTag=['hysteria'], outboundTag='hysteria')]))
        client = profile(entry, *outs)
        if sing:
            server = dict(inbounds=ins[:1], outbounds=sinks[:1])
            gaming_server(root, sing, stack, client, media, sinks[1]['settings']['port'])
        for name, cfg in [('server', server), ('client', client)]:
            path = root/(name+'.json')
            path.write_text(json.dumps(cfg))
            lab.start(stack, [xray, 'run', '-c', str(path)], root)
        await a.sleep(.5)
        await a.wait_for(check(stack, entry), 15)


if __name__ == '__main__':
    a.run(main(*sys.argv[1:]))
