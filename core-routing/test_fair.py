"""Measure short responses behind four busy downloads sharing one account."""
import asyncio
import runpy
import sqlite3
import sys
from pathlib import Path


class Stream:
    def __init__(self, size):
        self.remaining = size
        self.sent = 0

    async def read(self, size):
        n = min(size, self.remaining)
        self.remaining -= n
        return bytes(n)

    def write(self, data):
        self.sent += len(data)

    async def drain(self):
        await asyncio.sleep(0)


async def measure(path):
    meter = runpy.run_path(str(path))['Meter']
    with sqlite3.connect(':memory:') as db:
        for table in ('usage','usage_upload'):
            db.execute(f'CREATE TABLE {table} (nick TEXT PRIMARY KEY, bytes INTEGER)')
        account = meter('sample', dict(quota=0, mbps=8), db)
        streams = [Stream(262144) for _ in range(4)]
        clock = asyncio.get_running_loop().time
        start = clock()
        bulk = asyncio.gather(*(account.download(s,s) for s in streams))
        await asyncio.sleep(.005)
        delays = []
        for _ in range(3):
            ping = Stream(256)
            then = clock()
            await account.download(ping,ping)
            delays.append(round(1000*(clock()-then),1))
            assert ping.sent == 256
        await bulk
        elapsed = clock()-start
        assert account.used == 4*262144+3*256
        assert all(s.sent == 262144 for s in streams)
        assert elapsed >= account.used/account.rate-.003
        print('8 Mbps short response ms', delays, 'elapsed', round(elapsed,3))
        return max(delays)


async def switch_rate(path):
    # A slow upstream begins a read before a live 0 -> 8 Mbit/s change.
    cls = runpy.run_path(str(path))['Meter']
    with sqlite3.connect(':memory:') as db:
        for table in ('usage','usage_upload'):
            db.execute(f'CREATE TABLE {table} (nick TEXT PRIMARY KEY, bytes INTEGER)')
        meter = cls('sample',dict(quota=0,mbps=0),db)
        ready, release = asyncio.Event(), asyncio.Event()

        class Deferred(Stream):
            async def read(self, size):
                ready.set()
                await release.wait()
                return await super().read(size)

        stream = Deferred(262144)
        task = asyncio.create_task(meter.download(stream,stream))
        await asyncio.wait_for(ready.wait(),2)
        meter.apply(dict(quota=0,mbps=8))
        release.set()
        await asyncio.sleep(.001)
        short = Stream(256)
        clock = asyncio.get_running_loop().time
        start = clock()
        await meter.download(short,short)
        delay = 1000*(clock()-start)
        await task
        assert short.sent==256 and stream.sent==262144 and meter.used==262400
        print('live 0 -> 8 Mbps short response ms',round(delay,1))
        return delay


if __name__ == '__main__':
    peak = asyncio.run(measure(sys.argv[1] if len(sys.argv)>1 else Path(__file__).resolve().parents[1]/'lastos-limits.py'))
    if '--live' in sys.argv:
        peak = max(peak,asyncio.run(switch_rate(sys.argv[1])))
    if '--verify' in sys.argv and peak > 100:
        sys.exit('Latency check failed')
