"""One loopback trial. Run only on a disposable lab, with a baseline on stdin."""
import asyncio as aio
import json
import multiprocessing as mp
import hashlib
import sqlite3
import statistics
import sys
import time
from node import connect, policy, limits

HOST = "127.0.0.1"
DATA = bytes(65536)


def worker(pipe, gateway, names, candidate):
    async def serve():
        local = sqlite3.connect(":memory:")
        local.execute("CREATE TABLE usage(nick TEXT PRIMARY KEY,bytes INTEGER)")
        local.execute(candidate["UPLOAD_SCHEMA"])
        meter = candidate["Meter"]
        meter.connection.__globals__["GATEWAY_PORT"] = gateway
        meters = [meter(n, dict(quota=0, mbps=0), local) for n in names + ["probe"]]
        servers = [await aio.start_server(m.connection, HOST, 0) for m in meters]
        with connect("de") as db:
            def save(rows):
                with db.transaction():
                    db.cursor().executemany("""UPDATE lastvn.traffic
                        SET downloaded=downloaded+%s,uploaded=uploaded+%s WHERE name=%s""", rows)
            last = [(0, 0)] * len(names)
            pipe.send([s.sockets[0].getsockname()[1] for s in servers])
            while True:
                cmd = await aio.to_thread(pipe.recv)
                if cmd == "start":
                    start = time.process_time()
                    pipe.send(True)
                    continue
                now = [(m.used, m.uploaded) for m in meters[:-1]]
                rows = [(a-c,b-d,n) for (a,b),(c,d),n in zip(now,last,names)]
                await aio.to_thread(save, rows)
                last = now
                pipe.send(time.process_time()-start)
                if cmd == "stop":
                    return
    aio.run(serve())


async def echo(reader, writer):
    try:
        while data := await reader.read(131072):
            writer.write(data)
            await writer.drain()
    except ConnectionError:
        pass
    finally:
        writer.close()


async def trial(n, mode, candidate):
    names = ["tcp%03d"%i for i in range(n)]
    with connect("de") as db, db.transaction():
        if db.execute("SELECT count(*) n FROM route WHERE name !~ '^tcp[0-9]{3}$'").fetchone()["n"]:
            raise RuntimeError("Need an empty disposable benchmark database")
        for name in names:
            db.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (name,))
            policy(db, name, "de", 0, 0, "open")
    server = await aio.start_server(echo, HOST, 0)
    ctx = mp.get_context("fork")
    pipe, child = ctx.Pipe()
    proc = ctx.Process(target=worker, args=(child, server.sockets[0].getsockname()[1], names, candidate))
    proc.start()
    child.close()
    tasks = []
    try:
        ports = await aio.to_thread(pipe.recv)
        streams = [await aio.open_connection(HOST, port) for port in ports]
        counts = [0]*n
        latency = []

        async def load(i):
            r,w = streams[i]
            while True:
                w.write(DATA)
                assert await r.readexactly(len(DATA)) == DATA
                counts[i] += 1

        async def probe():
            r,w = streams[-1]
            while True:
                t = time.monotonic()
                w.write(b'ping')
                assert await r.readexactly(4) == b'ping'
                latency.append((time.monotonic()-t)*1000)
                await aio.sleep(.01)

        tasks = [aio.create_task(load(i)) for i in range(n)] + [aio.create_task(probe())]
        await aio.sleep(.7)
        pipe.send("start")
        await aio.to_thread(pipe.recv)
        before = counts.copy()
        latency.clear()
        t = time.monotonic()
        for i in range(1,4):
            await aio.sleep(max(0,t+i-time.monotonic()))
            pipe.send("flush")
            cpu = await aio.to_thread(pipe.recv)
        elapsed = time.monotonic()-t
        delta = [a-b for a,b in zip(counts,before)]
        assert min(delta)>0 and all(not task.done() for task in tasks)
        print(json.dumps(dict(users=n,mode=mode,mbps=sum(delta)*len(DATA)*8/elapsed/1e6,
            tcp_ms=statistics.median(latency),p95_ms=sorted(latency)[int(.95*len(latency))],
            meter_cpu=cpu/elapsed,seconds=elapsed)),flush=True)
        for task in tasks:
            task.cancel()
        await aio.gather(*tasks,return_exceptions=True)
        for _,w in streams:
            w.close()
        await aio.sleep(.1)
        pipe.send("stop")
        await aio.to_thread(pipe.recv)
    finally:
        proc.join(1)
        if proc.is_alive():
            proc.kill()
            proc.join()
        assert proc.exitcode == 0


if __name__ == "__main__":
    mode = sys.argv[2]
    candidate = limits
    if mode == "old":
        candidate = {"__name__":"baseline"}
        raw = sys.stdin.buffer.read()
        if hashlib.sha256(raw).hexdigest() != "54bc81d3a49d7ad3aabecb40c7debf7c491a323c19cadff0e0633a324d3baa4b":
            raise ValueError("Unexpected baseline")
        exec(raw,candidate)
    elif mode != "fast":
        raise ValueError("expected old or fast")
    aio.run(aio.wait_for(trial(int(sys.argv[1]), mode, candidate), 30))
