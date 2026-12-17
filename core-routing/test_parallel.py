"""One real Xray, a shared LastOS meter and two isolated loopback exits."""
import asyncio
from contextlib import AsyncExitStack
import json
from pathlib import Path
import runpy
import sqlite3
import sys
import tempfile
import uuid
from portal_route import WEB_DIRECT


async def run(binary, source, rounds):
    async with AsyncExitStack() as stack:
        def port(s):
            return s.sockets[0].getsockname()[1]

        async def listen(handler, host='127.0.0.1'):
            return await stack.enter_async_context(await asyncio.start_server(handler, host, 0))

        async def echo(r,w,label):
            try:
                hello = await r.readexactly(2)
                await r.readexactly(hello[1])
                w.write(bytes([5,0]))
                head = await r.readexactly(4)
                size = (await r.readexactly(1))[0] if head[3]==3 else {1:4,4:16}[head[3]]
                await r.readexactly(size+2)
                w.write(bytes([5,0,0,1,127,0,0,1,1,187]))
                while data := await r.readline():
                    w.write(label + data)
                    await w.drain()
            finally:
                w.close()

        de_connections = []
        def accept_de(r, w):
            de_connections.append(True)
            return asyncio.create_task(echo(r,w,b'DE'))

        de = await listen(accept_de, '::1')
        ru = await listen(lambda r,w: echo(r,w,b'RU'))
        front, back = [await listen(None) for _ in range(2)]
        user = str(uuid.uuid4())
        db = sqlite3.connect(':memory:')
        stack.callback(db.close)
        for table in ('usage','usage_upload'):
            db.execute(f'CREATE TABLE {table} (nick TEXT PRIMARY KEY, bytes INTEGER)')
        cls = runpy.run_path(str(source))['Meter']
        cls.connection.__globals__['GATEWAY_PORT'] = port(back)
        account = cls('sample', dict(quota=0,mbps=150,port=16101), db)
        relay = await listen(account.connection)
        sites = json.loads(Path(__file__).with_name('sites.json').read_text())
        cfg = dict(
            inbounds=[
                dict(tag='in',listen='127.0.0.1',port=port(front),protocol='socks',settings={}),
                dict(tag='gw',listen='127.0.0.1',port=port(back),protocol='vless',
                     settings=dict(clients=[dict(id=user)],decryption='none'))],
            outbounds=[
                dict(tag='meter',protocol='vless',settings=dict(vnext=[dict(address='127.0.0.1',
                     port=port(relay),users=[dict(id=user,encryption='none')])])),
                dict(tag='direct',protocol='socks',settings=dict(servers=[dict(address='::1',port=port(de))])),
                dict(tag='ru-v4',protocol='socks',settings=dict(servers=[dict(address='127.0.0.1',port=port(ru))]))],
            routing=dict(domainStrategy='AsIs',rules=[
                dict(inboundTag=['in'],outboundTag='meter'),
                WEB_DIRECT,
                dict(domain=sites['DirectSites'],outboundTag='ru-v4'),
                dict(ip=['192.0.2.1/32'],outboundTag='ru-v4'),
                dict(network='tcp',outboundTag='direct')]))
        f = stack.enter_context(tempfile.NamedTemporaryFile(suffix='.json'))
        f.write(json.dumps(cfg).encode())
        f.flush()
        front.close()
        back.close()
        proc = await asyncio.create_subprocess_exec(binary,'run','-c',f.name,stdout=asyncio.subprocess.DEVNULL)
        stack.push_async_callback(proc.wait)
        stack.callback(lambda: proc.terminate() if proc.returncode is None else None)

        async def connect(addr):
            for _ in range(60):
                try:
                    r,w = await asyncio.open_connection('127.0.0.1',cfg['inbounds'][0]['port'])
                    break
                except ConnectionRefusedError:
                    await asyncio.sleep(.05)
            else:
                raise RuntimeError('Xray not ready')
            w.write(b'\x05\x01\x00')
            assert await r.readexactly(2) == b'\x05\x00'
            w.write(b'\x05\x01\x00'+addr+b'\x01\xbb')
            header = await r.readexactly(4)
            assert header[:2] == b'\x05\x00'
            await r.readexactly({1:6,4:18}[header[3]])
            return r,w

        async def exchange(pair, label, data):
            r,w = pair
            w.write(data)
            await w.drain()
            assert await r.readexactly(len(data)+2) == label+data

        async def video():
            conn = await connect(b'\x03\x0atiktok.com')
            try:
                for i in range(rounds*10):
                    await exchange(conn,b'DE',str(i).encode()+b'x'*16384+b'\n')
                    await asyncio.sleep(.01)
            finally:
                conn[1].close()

        async def notifications():
            for i in range(rounds):
                await asyncio.sleep(.09)
                conn = await connect(b'\x03\x06vk.com' if i%2 else b'\x01\xc0\x00\x02\x01')
                try:
                    await exchange(conn,b'RU',b'notice\n')
                finally:
                    conn[1].close()

        async def route_check(host,expected):
            raw=host.encode()
            conn=await connect(bytes([3,len(raw)])+raw)
            try:
                await exchange(conn,expected,b'route\n')
            finally:
                conn[1].close()

        for domain in ('lastvn.ru','www.lastvn.ru'):
            await route_check(domain,b'DE')
        for domain in ('test.lastvn.ru','otherlastvn.ru','example.ru','xn--e1afmkfd.xn--p1ai','vk.com'):
            await route_check(domain,b'RU')
        print('EXACT_WEB_DE OTHER_RU_OK cap=150Mbps')
        await asyncio.gather(video(),notifications())
        # The same DE flow must survive the loss of RU. Neither a domain
        # nor an IP-only request may escape through the default backend.
        stream = await connect(b'\x03\x0atiktok.com')
        try:
            await exchange(stream,b'DE',b'before\n')
            count = len(de_connections)
            ru.close()
            await ru.wait_closed()
            for address in (b'\x03\x06vk.com', b'\x01\xc0\x00\x02\x01'):
                r,w = await connect(address)
                try:
                    w.write(b'notice\n')
                    try:
                        assert await asyncio.wait_for(r.read(1),5) == b''
                    except ConnectionResetError:
                        pass
                finally:
                    w.close()
                await exchange(stream,b'DE',b'after\n')
                assert len(de_connections)==count
        finally:
            stream[1].close()
        print('RU_DOWN_CLOSED DE_STREAM_OK')
        assert account.used > rounds*10*16384
        print('PARALLEL_OK DE continuous frames',rounds*10,'RU connections',rounds)


if __name__ == '__main__':
    count = int(sys.argv[3])
    asyncio.run(asyncio.wait_for(run(sys.argv[1],sys.argv[2],count),10+count*.3))
