"""Synthetic download pacing test. No network, disk database or real accounts."""
import asyncio
import runpy
import sqlite3
import sys
from pathlib import Path

module = runpy.run_path(sys.argv[1] if len(sys.argv)>1 else str(Path(__file__).with_name("lastos-limits.py")))
block = bytes(65536)


class Stream:
    def __init__(self, chunks):
        self.chunks = chunks
        self.total = 0

    async def read(self, size):
        self.chunks -= 1
        return block if self.chunks >= 0 else b""

    def write(self, data):
        self.total += len(data)

    async def drain(self):
        await asyncio.sleep(0)


async def main():
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE usage(nick TEXT PRIMARY KEY, bytes INTEGER)")
    db.execute(module.get("UPLOAD_SCHEMA", "CREATE TABLE usage_upload(nick TEXT PRIMARY KEY, bytes INTEGER)"))
    for rate in (300, 500, 1000, 1500, 2000, 0):
        meter = module["Meter"](f"test{rate}", dict(mbps=rate, quota=0), db)
        streams = [Stream(256) for _ in range(4)]
        clock = asyncio.get_running_loop().time
        start = clock()
        await asyncio.gather(*(meter.download(s, s) for s in streams))
        elapsed = clock() - start
        assert meter.used == sum(s.total for s in streams) == 1024 * len(block)
        if rate:
            assert elapsed >= meter.used / meter.rate - 0.003
            print(rate, round(meter.used * 8 / elapsed / 1e6), "Mbps")
    meter = module["Meter"]("quota", dict(mbps=1, quota=0), db)
    stream = Stream(3)
    task = asyncio.create_task(meter.download(stream, stream))
    await asyncio.sleep(.01)
    meter.apply(dict(mbps=0, quota=1234))
    await asyncio.wait_for(task, .2)
    assert meter.used == stream.total == meter.saved == 1234
    meter.apply(dict(mbps=0, quota=0, blocked=True))
    await meter.download(stream, stream)
    assert stream.total == 1234


asyncio.run(main())
