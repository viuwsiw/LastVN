"""Bounded TCP throughput and echo RTT measurements inside the existing WG link."""
import asyncio as a
from contextlib import AsyncExitStack, asynccontextmanager
import math
from statistics import median
from time import monotonic

from link_pace import DE, RU, bind, need
from wss_mtu import BLOCK, check_mss, expect

PORT = 11090
FLOWS, SAMPLES, BLOCKS = 4, 3, 128  # 4 x 8 MiB per sample
PING_INTERVAL = .003
MAX_PINGS = 20000
DIRECTIONS = ('de_ru', 'ru_de')


async def _payload(r, w, sending):
    if sending:
        for _ in range(BLOCKS):
            w.write(BLOCK)
            await w.drain()
        await expect(r, b'K')
    else:
        for _ in range(BLOCKS):
            need(await r.readexactly(len(BLOCK)) == BLOCK, 'PROBE_CONTENT_MISMATCH')
        w.write(b'K')
        await w.drain()


@asynccontextmanager
async def serving():
    """RU. One listener per phase, fixed budget even across disconnects."""
    budget = {b'U': FLOWS, b'D': FLOWS, b'P': 2}
    tasks = {}

    async def handle(r, w):
        try:
            async with a.timeout(55):
                async with a.timeout(4):
                    mode = await r.readexactly(1)
                if not budget.get(mode):
                    return
                budget[mode] -= 1
                w.write(b'R')
                await w.drain()
                if mode == b'P':
                    for _ in range(MAX_PINGS):
                        w.write(await r.readexactly(4))
                        await w.drain()
                else:
                    for _ in range(SAMPLES):
                        if mode == b'D':
                            await expect(r, b'G')
                        await _payload(r, w, mode == b'D')
        except (OSError, EOFError, TimeoutError, RuntimeError):
            # A failed stream closes without the expected data or acknowledgment.
            w.transport.abort()
        finally:
            w.close()

    def accept_peer(r, w):
        if w.get_extra_info('peername')[0] != DE or len(tasks) >= 2 * (FLOWS + 1):
            w.close()
            return
        task = a.create_task(handle(r, w))
        tasks[task] = w
        task.add_done_callback(tasks.pop)

    with bind(RU, PORT) as sock:
        server = await a.start_server(accept_peer, sock=sock, backlog=16)
        try:
            yield
        finally:
            server.close()
            pending = list(tasks)
            for task in pending:
                tasks[task].transport.abort()
                task.cancel()
            await a.gather(*pending, return_exceptions=True)
            await server.wait_closed()


@asynccontextmanager
async def _connect(mode):
    sock = bind(DE, 0)
    try:
        await a.get_running_loop().sock_connect(sock, (RU, PORT))
        r, w = await a.open_connection(sock=sock)
    except BaseException:
        sock.close()
        raise
    try:
        check_mss(w, True)
        w.write(mode)
        await expect(r, b'R')
        yield r, w
        w.close()
        await w.wait_closed()
    except BaseException:
        # A dead tunnel can otherwise leave unsent data pending after timeout.
        w.transport.abort()
        raise


async def _latency(r, w, stop, delays):
    # Pipeline probes so a WAN RTT does not limit us to a handful of samples.
    pending = a.Queue(maxsize=64)

    async def send():
        for seq in range(MAX_PINGS):
            if stop.is_set():
                await pending.put(None)
                return
            token = seq.to_bytes(4, 'big')
            started = monotonic()
            w.write(token)
            await pending.put((token, started))
            await w.drain()
            await a.sleep(PING_INTERVAL)
        raise RuntimeError('PROBE_ECHO_BUDGET')

    async with a.TaskGroup() as group:
        group.create_task(send())
        while (item := await pending.get()) is not None:
            token, started = item
            await expect(r, token)
            delays.append((monotonic() - started) * 1000)


async def _direction(upload):
    speeds, delays = [], []
    async with AsyncExitStack() as stack:
        ping = await stack.enter_async_context(_connect(b'P'))
        streams = [await stack.enter_async_context(_connect(b'U' if upload else b'D'))
                   for _ in range(FLOWS)]
        stop = a.Event()
        async with a.TaskGroup() as group:
            group.create_task(_latency(*ping, stop, delays))
            for _ in range(SAMPLES):
                start = monotonic()
                async with a.timeout(15), a.TaskGroup() as tx:
                    for r, w in streams:
                        if not upload:
                            w.write(b'G')
                        tx.create_task(_payload(r, w, upload))
                speeds.append(FLOWS * BLOCKS * len(BLOCK) * 8 / 1e6 / (monotonic() - start))
            stop.set()
    need(len(delays) >= 20, 'INSUFFICIENT_RTT_SAMPLES')
    return median(speeds), sorted(delays)[math.ceil(.95 * len(delays)) - 1], len(delays)


async def measure(label):
    """DE. New transport connections for each direction and each phase."""
    result = {}
    async with a.timeout(100):
        for name in DIRECTIONS:
            speed, p95, n = await _direction(name == 'de_ru')
            result[name + '_mbps'] = speed
            result[name + '_p95_ms'] = p95
            print(label, name.upper(), 'Mbps %.1f P95_ms %.1f N %d' % (speed, p95, n), flush=True)
    return result


def accept(before, after):
    gains = []
    latency_ok = True
    for name in DIRECTIONS:
        x, y = (row[name + '_mbps'] for row in (before, after))
        p, q = (row[name + '_p95_ms'] for row in (before, after))
        need(all(math.isfinite(v) and v > 0 for v in (x, y, p, q)), 'INVALID_PROBE_RESULT')
        print('SUMMARY', name.upper(), 'Mbps %.1f -> %.1f P95_ms %.1f -> %.1f' %
              (x, y, p, q), flush=True)
        if q > p + max(10., p * .2):
            print('REJECT_LATENCY', name.upper(), flush=True)
            latency_ok = False
        gains.append(y / x)
    if min(gains) < .9 or max(gains) < 1.1:
        print('REJECT_SPEED', flush=True)
        return False
    return latency_ok
