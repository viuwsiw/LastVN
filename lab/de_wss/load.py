"""Client-side short requests during real WSS downloads in isolated namespaces."""
import asyncio as a
import statistics
import sys
import time

BLOCK = b'z' * 65536


async def request(profile, bulk=False):
    r, w = await a.open_connection('127.0.0.1', 10802 + profile)
    try:
        w.write(b'\x05\x01\x00')
        assert await r.readexactly(2) == b'\x05\x00'
        host = b'origin.test'
        start = time.monotonic()
        w.write(b'\x05\x01\x00\x03'+bytes([len(host)])+host+(9090).to_bytes(2,'big'))
        assert (await r.readexactly(10))[:2] == b'\x05\x00'
        data = b'GET /' + (b'bulk' if bulk else b'') + b' HTTP/1.1\r\nHost: origin.test\r\n\r\n'
        w.write(data)
        await w.drain()
        if bulk:
            for _ in range(96):
                assert await r.readexactly(len(BLOCK)) == BLOCK
        else:
            assert await r.readexactly(len(data)) == data
        return (time.monotonic() - start) * 1000
    finally:
        w.close()


async def test(mode):
    for _ in range(2):
        idle = await a.gather(request(1), request(2))
    t = time.monotonic()
    jobs = [a.create_task(request(i, True)) for _ in range(4) for i in (1, 2)]
    await a.sleep(.55)
    samples = {1: [], 2: []}

    async def probe(i):
        samples[i].append(await request(i))

    async with a.TaskGroup() as group:
        for _ in range(36):
            if any(j.done() for j in jobs):
                raise RuntimeError('load finished early')
            group.create_task(probe(1))
            group.create_task(probe(2))
            await a.sleep(.08)
    durations = await a.gather(*jobs)
    for i, times in samples.items():
        p95 = statistics.quantiles(times, n=20, method='inclusive')[18]
        print('RESULT', mode, 'WS', i, 'idle', round(idle[i-1],1),
              'p50', round(statistics.median(times),1), 'p95', round(p95,1),
              'max', round(max(times),1), 'Mbps', round(4*6*2**20*8/1000/max(durations[i-1::2]),2),
              'n', len(times), flush=True)
    print('TOTAL_Mbps', round(48*2**20*8/1e6/(time.monotonic()-t),2))


if __name__ == '__main__':
    a.run(a.wait_for(test(sys.argv[1]), timeout=35))
