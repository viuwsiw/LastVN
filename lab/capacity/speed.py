"""Local netns only. Four new TCP connections and one byte ACK after each payload."""
import asyncio as a
import json
import os
from pathlib import Path
import statistics
import sys
import time

BLOCK = bytes(range(256)) * 256
PORT = 11087


async def serve(r, w):
    try:
        mode = await r.readexactly(1)
        if mode == b'P':
            while True:
                w.write(await r.readexactly(64))
                await w.drain()
        if mode == b'U':
            n = int.from_bytes(await r.readexactly(2))
            assert 0 < n <= 512
            for _ in range(n):
                if await r.readexactly(65536) != BLOCK:
                    raise ValueError('data corruption')
            w.write(b'K')
            await w.drain()
    except a.IncompleteReadError:
        pass
    finally:
        w.close()


async def server():
    async with await a.start_server(serve, '::', PORT) as s:
        await s.serve_forever()


def counters(pids):
    ticks = os.sysconf('SC_CLK_TCK')
    cpu = [sum(map(int, Path('/proc', pid, 'stat').read_text().rsplit(')', 1)[1].split()[11:13])) / ticks
           for pid in pids]
    out = {}
    lines = Path('/proc/net/snmp').read_text().splitlines()
    for keys, values in zip(lines[::2], lines[1::2]):
        out.update(dict(zip(keys.split()[1:], map(int, values.split()[1:]))))
    return cpu + [out['RcvbufErrors'], out['RetransSegs'], out['OutDatagrams']]


async def test(host, label, workload, pids):
    n = {'short':64, 'long':256, 'reverse':128}[workload]
    async def stream():
        r, w = await a.open_connection(host, PORT)
        try:
            w.write(b'U' + n.to_bytes(2))
            for _ in range(n):
                w.write(BLOCK)
                await w.drain()
            assert await r.readexactly(1) == b'K'
        finally:
            w.close()

    r, w = await a.open_connection(host, PORT)
    async def ping():
        start = time.monotonic()
        w.write(BLOCK[:64])
        assert await r.readexactly(64) == BLOCK[:64]
        return 1000*(time.monotonic()-start)
    w.write(b'P')
    idle = await ping()
    before = counters(pids)
    times = []
    start = time.monotonic()
    async def group():
        await a.gather(*(stream() for _ in range(4)))
        return time.monotonic()-start
    bulk = a.create_task(group())
    try:
        while not bulk.done():
            times.append(await ping())
        elapsed = await bulk
    finally:
        w.close()
    after = counters(pids)
    diff = [b-x for x,b in zip(before, after)]
    print('SPEED', json.dumps(dict(path=label,work=workload,
        mbps=round(4*n*len(BLOCK)*8/elapsed/1e6,2), idle=round(idle,2),
        median=round(statistics.median(times),2), worst=round(max(times),2), samples=len(times),
        cpu_ms=[round(x*1000) for x in diff[:-3]], drops=diff[-3], retrans=diff[-2], udp=diff[-1])), flush=True)


if __name__ == '__main__':
    if sys.argv[1] == 'server':
        a.run(server())
    else:
        a.run(a.wait_for(test(*sys.argv[1:4],sys.argv[4:]), 50))
