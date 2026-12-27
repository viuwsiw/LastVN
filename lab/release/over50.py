"""Disposable RU nginx → WG-over-WSS → DE nginx → mock WS → RU echo."""
import asyncio
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile

from aiohttp import ClientSession, TCPConnector, WSMsgType, WSServerHandshakeError, web
from aiohttp.abc import AbstractResolver

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'core-routing'))
import over50_nginx as n

role, directory = sys.argv[1:]
root = Path(directory)
assert os.getenv('RUNNER_TEMP') and root.is_dir()
assert os.stat('/proc/self/ns/net').st_ino != os.stat('/proc/1/ns/net').st_ino
os.environ['SSL_CERT_FILE'] = str(root / 'cert')
n.HOST, n.PUBLIC6, n.PUBLIC4 = 'lab.invalid', 'fd12::2', '127.0.0.1'
HOST, PATH = '92-243-74-67.sslip.io', '/lab-private-xray'
ECHO = 11092
SIZE = (256 << 10) + 71


class LabResolver(AbstractResolver):
    async def resolve(self, host, port=0, family=socket.AF_INET6):
        assert host == n.HOST
        return [dict(hostname=host, host=n.PUBLIC6, port=port, family=socket.AF_INET6,
                     proto=socket.IPPROTO_TCP, flags=socket.AI_NUMERICHOST)]

    async def close(self):
        pass


async def wait(mark):
    async with asyncio.timeout(25):
        while not (root / mark).exists():
            await asyncio.sleep(.1)


async def ru():
    async def echo(reader, writer):
        try:
            assert writer.get_extra_info('peername')[0] == n.DE
            data = await reader.readexactly(SIZE)
            writer.write(data[::-1])
            await writer.drain()
        finally:
            writer.close()

    await wait('de-ready')
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
        s.settimeout(3)
        assert s.connect_ex(('fd12::1', n.INNER_PORT)) != 0
    async with await asyncio.start_server(echo, n.RU, ECHO):
        await asyncio.to_thread(n.verify_internal)
        await asyncio.to_thread(n.verify, False)
        (root / 'ru-ready').touch()
        await wait('de-done')


async def de():
    calls = []

    async def mock(req):
        calls.append(req.raw_path)
        assert req.remote == '127.0.0.1' and req.host == HOST and req.raw_path == PATH
        assert set(k.lower() for k in req.headers) <= {
            'host', 'connection', 'upgrade', 'sec-websocket-version',
            'sec-websocket-key', 'sec-websocket-protocol'}
        ws = web.WebSocketResponse(protocols=('lab',))
        await ws.prepare(req)
        async for message in ws:
            assert message.type == WSMsgType.BINARY and len(message.data) == SIZE
            reader, writer = await asyncio.open_connection(n.RU, ECHO, local_addr=(n.DE, 0))
            try:
                writer.write(message.data)
                await writer.drain()
                await ws.send_bytes(await reader.readexactly(SIZE))
            finally:
                writer.close()
        return ws

    app = web.Application()
    app.router.add_get(PATH, mock)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    await web.TCPSite(runner, '127.0.0.1', n.BACKEND).start()
    (root / 'de-ready').touch()
    await wait('ru-ready')
    await asyncio.to_thread(n.verify, True)
    assert calls == [PATH] * 3
    url = f'wss://{n.HOST}:{n.PORT}{n.PATH}'
    tls = dict(ssl=ssl.create_default_context())
    connector = TCPConnector(resolver=LabResolver(), family=socket.AF_INET6)
    async with ClientSession(connector=connector) as session:
        async def reject(target, status, **options):
            try:
                async with session.ws_connect(target, **options):
                    raise AssertionError('unexpected upgrade')
            except WSServerHandshakeError as err:
                assert err.status == status, (err.status, status)
        await reject(f'ws://[{n.DE}]:{n.INNER_PORT}{n.PATH}', 403)
        for suffix in ('/extra', '?target=example.invalid', '-other'):
            await reject(url + suffix, 404, **tls)
        for method, status in (('GET', 400), ('POST', 405)):
            async with session.request(method, url.replace('wss:', 'https:'), **tls) as reply:
                assert reply.status == status
        assert len(calls) == 3
        headers = {'Host': n.HOST, 'X-Forwarded-For': '192.0.2.1', 'Cookie': 'mock=1',
                   'User-Agent': 'lab/1', 'Authorization': 'test', 'X-Real-IP': '192.0.2.1'}
        async with session.ws_connect(url, headers=headers, protocols=('lab',), **tls) as ws:
            assert ws.protocol == 'lab'
            payload = os.urandom(SIZE)
            await ws.send_bytes(payload)
            assert await ws.receive_bytes() == payload[::-1]
        assert calls == [PATH] * 4
        print('OVER50_PREFIX_HEADERS_ACL_AND_RETURN_PATH_OK')
        await runner.cleanup()
        await reject(url, 502, **tls)
        print('OVER50_BACKEND_DOWN_CLOSED')
    (root / 'de-done').touch()


async def run():
    async with asyncio.timeout(50):
        if role == 'ru':
            return await ru()
        assert role == 'de'
        cfg = {'inbounds': [dict(listen='127.0.0.1', port=n.BACKEND, protocol='vless',
                                 settings={'clients': [{'id': '00000000-0000-4000-8000-000000000001'}]},
                                 streamSettings={'network': 'ws', 'wsSettings': {'path': PATH}})]}
        site = f"""server_name {HOST};
location = {PATH} {{
    proxy_pass http://127.0.0.1:{n.BACKEND};
    proxy_set_header Upgrade $http_upgrade;
}}"""
        with tempfile.TemporaryDirectory(dir=root) as folder:
            Path(folder, 'relay.conf').write_bytes(n.de_site(cfg, site))
            cmd = ['nginx', '-p', folder+'/', '-c', 'relay.conf', '-e', 'stderr']
            subprocess.run([*cmd, '-t', '-q'], check=True, timeout=5)
            proc = subprocess.Popen(cmd)
            try:
                while f'[{n.DE}]:{n.INNER_PORT}' not in n.run('ss', '-Hln6t', f'sport = :{n.INNER_PORT}'):
                    assert proc.poll() is None
                    await asyncio.sleep(.05)
                await de()
            finally:
                proc.terminate()
                proc.wait(timeout=5)


if role == 'install':
    conf = root / 'nginx.conf'
    body = conf.read_bytes().replace(b'        ssl_certificate cert;', b'''        listen 19450 ssl;
        server_name lab.invalid;
        location / { return 404; }
        ssl_certificate cert;''')
    conf.write_bytes(n.ru_site(body))
else:
    asyncio.run(run())
