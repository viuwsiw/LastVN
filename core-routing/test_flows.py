import asyncio
import ipaddress
import runpy
import sqlite3
import sys

async def run(path):
    meter=runpy.run_path(path)['Meter']
    db=sqlite3.connect(':memory:')
    for table in ('usage','usage_upload'):
        db.execute(f'CREATE TABLE {table} (nick TEXT PRIMARY KEY, bytes INTEGER)')
    peers=set()
    async def gateway(r,w):
        peers.add(w.get_extra_info('peername')[0])
        w.write(await r.readexactly(1))
        await w.drain()
        w.close()
    async def client(port):
        r,w=await asyncio.open_connection('127.0.0.1',port)
        w.write(b'x')
        assert await r.readexactly(1)==b'x'
        w.close()
        await w.wait_closed()
    async with await asyncio.start_server(gateway,'127.0.0.1',0) as server:
        meter.connection.__globals__['GATEWAY_PORT']=server.sockets[0].getsockname()[1]
        for port in (16100,17099):
            m=meter(str(port),dict(port=port,quota=0,mbps=0),db)
            async with await asyncio.start_server(m.connection,'127.0.0.1',0) as relay:
                await asyncio.gather(*(client(relay.sockets[0].getsockname()[1]) for _ in range(16)))
            for _ in range(100):
                await asyncio.sleep(.01)
                if not m.flow_busy: break
            assert not m.flow_busy
    nets=lambda prefix:{ipaddress.ip_network(f'{p}/{prefix}',strict=False) for p in peers}
    assert len(nets(30))==32 and len(nets(19))==2 and all(n.is_loopback for n in nets(19))
    print('FLOW_NETWORKS_OK 2 accounts 32 TCP streams')
if __name__=='__main__':
    asyncio.run(asyncio.wait_for(run(sys.argv[1]),10))
