"""Loopback-only concurrent uploads with synthetic data, no production settings."""
import asyncio
import runpy
import sys
from pathlib import Path
from types import SimpleNamespace

Meter = runpy.run_path(str(Path(__file__).resolve().parents[1]/'lastos-limits.py'))['Meter']
BLOCK = bytes(range(256))*256


async def run(seconds, mbps):
    clock = asyncio.get_running_loop().time
    complete = asyncio.Queue()
    async def relay(reader, writer):
        counter = SimpleNamespace(uploaded=0)
        progress = [0]
        try:
            await Meter.upload(counter, reader, writer, progress)
            await complete.put((counter.uploaded, progress[0]))
        finally:
            writer.close()

    async with await asyncio.start_server(relay,'127.0.0.1',0) as server:
        port = server.sockets[0].getsockname()[1]
        async def flow():
            r,w = await asyncio.open_connection('127.0.0.1',port)
            total = 0
            start = clock()
            try:
                while clock()-start < seconds:
                    w.write(BLOCK)
                    await w.drain()
                    assert await r.readexactly(len(BLOCK)) == BLOCK
                    total += len(BLOCK)
                    # Independent per-sender pacing.
                    await asyncio.sleep(max(0,start+total/(mbps*125000)-clock()))
                w.write_eof()
                assert await r.read() == b''
                return total
            finally:
                w.close()
        totals = await asyncio.gather(*(flow() for _ in range(4)))
        counted = [await complete.get() for _ in totals]
        assert sorted(counted) == sorted((v,v) for v in totals)
        print('SOAK_OK seconds',seconds,'bytes',totals)


if __name__=='__main__':
    duration=int(sys.argv[1]) if len(sys.argv)>1 else 60
    mbps = int(sys.argv[2]) if len(sys.argv)>2 else 125
    if not (1 <= mbps <= 2000 and 1 <= duration <= 3600):
        raise SystemExit('seconds 1..3600, Mbps per flow 1..2000')
    asyncio.run(asyncio.wait_for(run(duration, mbps),duration+10))
