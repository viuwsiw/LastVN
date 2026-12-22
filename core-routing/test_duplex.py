"""Loopback only. Simultaneous TCP sessions, synthetic accounts, in-memory usage."""
import asyncio
import runpy
import sqlite3
import sys
from pathlib import Path

meter = runpy.run_path(sys.argv[1] if __name__ == '__main__' and len(sys.argv)>1 else str(Path(__file__).resolve().parents[1]/'lastos-limits.py'))['Meter']
payload = b'12345678'*32768


async def pair(shared, down_first):
    db = sqlite3.connect(':memory:')
    for table in ('usage','usage_upload'):
        db.execute(f'CREATE TABLE {table} (nick TEXT PRIMARY KEY, bytes INTEGER)')
    accounts=[meter(str(i),dict(quota=0,mbps=0),db) for i in range(1 if shared else 2)]
    received=asyncio.Queue()

    async def gateway(reader,writer):
        try:
            if down_first:
                writer.write(b'response')
                writer.write_eof()
            data=await reader.read()
            if not down_first:
                await asyncio.sleep(.02)
                writer.write(b'response')
                writer.write_eof()
            await received.put(data)
        finally:
            writer.close()

    async def client(relay,i):
        r,w=await asyncio.open_connection('127.0.0.1',relay.sockets[0].getsockname()[1])
        try:
            if down_first:
                assert await r.read()==b'response'
                await asyncio.sleep(.03)
            w.write(bytes([i])+payload)
            await w.drain()
            w.write_eof()
            if not down_first:
                assert await r.read()==b'response'
        finally:
            w.close()

    async with await asyncio.start_server(gateway,'127.0.0.1',0) as server:
        meter.connection.__globals__['GATEWAY_PORT']=server.sockets[0].getsockname()[1]
        async with await asyncio.start_server(accounts[0].connection,'127.0.0.1',0) as a, await asyncio.start_server(accounts[-1].connection,'127.0.0.1',0) as b:
            await asyncio.gather(client(a,1),client(b,2))
            packets=sorted([await received.get(),await received.get()])
            assert packets==[bytes([i])+payload for i in (1,2)], [len(p) for p in packets]
            for acc in accounts:
                if hasattr(acc,"uploaded"):
                    assert acc.uploaded==(len(payload)+1)*(2 if shared else 1)
    db.close()


async def test():
    for same in (True,False):
        for first in (False,True):
            label=('same' if same else 'distinct')+(' down-first' if first else ' up-first')
            try:
                await asyncio.wait_for(pair(same,first),5)
            except (OSError,AssertionError,asyncio.TimeoutError) as exc:
                print(label,'FAIL',type(exc).__name__)
                failures.append(label)
            else:
                print(label,'OK')

if __name__=='__main__':
    failures=[]
    asyncio.run(test())
    sys.exit(bool(failures))
