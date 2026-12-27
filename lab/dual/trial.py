"""Disposable Docker-only DE rehearsal. All transport listeners bind loopback."""

import asyncio as a
import json
import os
from pathlib import Path
import runpy
import sqlite3
import sys
import time

import psycopg
from psycopg import sql

HERE = Path("/fixture")
TMP = Path("/tmp")
XRAY = str(HERE / "xray")
HOST = "127.0.0.1"
CONTROL = TMP / "control.sock"
PG = dict(host="pg", dbname="lastvn_accounts", connect_timeout=3)
COUNT = 100
settings = {f"u{i}": dict(port=16100 + i, mbps=0, quota=0, blocked=False) for i in range(COUNT)}


async def echo(r, w):
    try:
        while data := await r.read(131072):
            w.write(data)
            await w.drain()
    except ConnectionError:
        pass
    finally:
        w.close()


def setup(db):
    assert db.execute("SHOW server_version_num").fetchone()[0].startswith("17")
    db.execute((HERE / "schema.sql").read_text())
    db.execute("CREATE ROLE vpn_control; CREATE ROLE vpn_reader")
    db.execute(
        sql.SQL("CREATE ROLE vpn_meter LOGIN PASSWORD {}").format(
            sql.Literal(os.environ["PGPASSWORD"])
        )
    )
    db.execute((HERE / "roles.sql").read_text())
    with db.cursor() as c:
        c.executemany("INSERT INTO lastvn.identities VALUES (%s)", [(n,) for n in settings])
        c.executemany(
            "INSERT INTO lastvn.limits VALUES (%s,0,0,%s,false,false,'{}')",
            [(n, s["port"]) for n, s in settings.items()],
        )
    ref = runpy.run_path(str(HERE / "old.py"))
    config = dict(inbounds=[dict(tag="test", settings={})], outbounds=[])
    raw, gateway, policy = ref["compile_configs"](config, settings)
    (TMP / "settings.json").write_bytes(policy)
    # Only the disposable echo endpoint is allowed. No external traffic.
    gateway = json.loads(gateway)
    gateway["log"] = {"access": "none", "loglevel": "error"}
    gateway["outbounds"][0]["settings"] = {
        "finalRules": [
            dict(action="allow", ip=[HOST + "/32"], network="tcp", port=15999),
            dict(action="block", ip=["0.0.0.0/0", "::/0"]),
        ]
    }
    (TMP / "egress.json").write_text(json.dumps(gateway))
    ingress = json.loads(raw)
    ingress["log"] = {"access": "none", "loglevel": "error"}
    ingress["inbounds"] = [
        dict(
            listen=HOST,
            port=17100 + i,
            protocol="dokodemo-door",
            tag=name,
            settings=dict(address=HOST, port=15999, network="tcp"),
        )
        for i, name in enumerate(settings)
    ]
    ingress["routing"]["rules"] = [
        dict(type="field", inboundTag=[name], outboundTag="lastos-limit-" + name)
        for name in settings
    ]
    (TMP / "ingress.json").write_text(json.dumps(ingress))


async def until(check):
    async with a.timeout(12):
        while not check():
            await a.sleep(0.05)


async def ready(port):
    async with a.timeout(8):
        while True:
            try:
                _, w = await a.open_connection(HOST, port)
                w.close()
                await w.wait_closed()
                return
            except OSError:
                await a.sleep(0.05)


def totals(db):
    return db.execute(
        "SELECT name,downloaded,uploaded FROM lastvn.traffic ORDER BY name"
    ).fetchall()


def pair(db):
    return db.execute("SELECT downloaded,uploaded FROM lastvn.traffic WHERE name='u0'").fetchone()


async def change(db, mbps=0, quota=0, blocked=False):
    settings["u0"].update(mbps=mbps, quota=quota, blocked=blocked)
    db.execute(
        "UPDATE lastvn.limits SET mbps=%s,quota_bytes=%s,blocked=%s WHERE name='u0'",
        (mbps, quota, blocked),
    )
    r, w = await a.open_unix_connection(CONTROL)
    w.write(json.dumps(settings).encode() + b"\0")
    await w.drain()
    assert await r.readline() == b"OK\n"
    w.close()
    await w.wait_closed()


async def send(stream, size):
    r, w = stream
    data = b"x" * size
    w.write(data)
    await w.drain()
    received = await a.wait_for(r.readexactly(size), 8)
    assert received == data


async def fault_tests(db, stream):
    # The same established connection sees all changes without a reconnect.
    initial = pair(db)
    await change(db, mbps=2)
    start = time.monotonic()
    await send(stream, 125000)
    duration = time.monotonic() - start
    assert duration >= 0.49, duration
    print("LIVE_LIMIT_OK 2Mbps elapsed", round(duration, 3))
    # Confirm actual progress before dropping the rate cap mid-stream.
    r, w = stream
    body = b"p" * 1000000
    w.write(body)
    await w.drain()
    first = await a.wait_for(r.readexactly(4096), 4)
    start = time.monotonic()
    await change(db)
    rest = await a.wait_for(r.readexactly(len(body) - len(first)), 3)
    assert first + rest == body
    print("MIDSTREAM_UNCAP_OK remaining_seconds", round(time.monotonic() - start, 3))
    before = tuple(v + 125000 + len(body) for v in initial)
    await until(lambda: pair(db) == before)
    db.execute("ALTER ROLE vpn_meter NOLOGIN")
    await send(stream, 65536)
    target = tuple(v + 65536 for v in before)
    with sqlite3.connect(TMP / "usage.db") as cache:

        def pending():
            return cache.execute("SELECT d,u FROM vpn_outbox WHERE nick='u0'").fetchone()

        await until(lambda: pending() == target)
        assert pair(db) == before
        db.execute("ALTER ROLE vpn_meter LOGIN")
        await until(lambda: pair(db) == target and pending() is None)
    print("OUTBOX_REPLAY_OK", target)
    await change(db, quota=sum(target) + 4096)
    r, w = stream
    w.write(b"z" * 8192)
    await w.drain()
    assert not await a.wait_for(r.read(), 5)
    await until(lambda: pair(db) == (target[0], target[1] + 4096))
    print("DUPLEX_CUTOFF_OK", pair(db))
    await change(db)
    r, w = await a.open_connection(HOST, 17100)
    await send((r, w), 4096)
    await change(db, blocked=True)
    assert not await a.wait_for(r.read(), 5)
    w.close()
    await change(db)
    print("LIVE_BLOCK_OK")


async def phase(db, version, faults):
    initial = totals(db)
    CONTROL.unlink(missing_ok=True)
    meter = await a.create_subprocess_exec(sys.executable, "-Bu", str(HERE / "trial.py"), version)
    streams = []
    try:
        await until(CONTROL.is_socket)
        await ready(16099)
        assert totals(db) == initial
        with sqlite3.connect(TMP / "usage.db") as cache:
            assert (
                cache.execute(
                    "SELECT nick,a.bytes,b.bytes FROM usage a JOIN usage_upload b USING(nick) ORDER BY nick"
                ).fetchall()
                == initial
            )
        streams = await a.gather(*(a.open_connection(HOST, 17100 + i) for i in range(COUNT)))
        await a.gather(*(send(s, 1024) for s in streams))
        await until(
            lambda: len(totals(db)) == COUNT
            and all(
                d > base[1] and u > base[2]
                for (_, d, u), base in zip(totals(db), initial or [(None, 0, 0)] * COUNT)
            )
        )
        before = totals(db)
        rounds = 32
        per_round = 65536
        for run in range(3):
            # Report aggregate TCP payload and the tail of the time for all
            # 100 echoes to complete. This is not a WAN ping measurement.
            times = []
            for _ in range(rounds):
                start = time.monotonic()
                await a.gather(*(send(s, per_round) for s in streams))
                times.append(time.monotonic() - start)
            size = (run + 1) * rounds * per_round
            target = [(n, d + size, u + size) for n, d, u in before]
            await until(lambda: totals(db) == target)
            print(
                "XRAY_100_OK",
                version,
                round(COUNT * rounds * per_round * 8 / sum(times) / 1e6, 2),
                "Mbps",
                round(sorted(times)[-2] * 1000, 2),
                "batch_p95_ms",
                flush=True,
            )
        if faults:
            await fault_tests(db, streams[0])
    finally:
        for _, w in streams:
            w.close()
        if meter.returncode is None:
            meter.terminate()
        assert await a.wait_for(meter.wait(), 10) == 0
    with sqlite3.connect(TMP / "usage.db") as cache:
        assert cache.execute("SELECT count(*) FROM vpn_outbox").fetchone() == (0,)
        assert cache.execute(
            "SELECT nick,a.bytes,b.bytes FROM usage a JOIN usage_upload b USING(nick) ORDER BY nick"
        ).fetchall() == totals(db)
    print("STOP_FLUSH_OK", version)


async def main():
    with psycopg.connect(**PG, user="postgres", autocommit=True) as db:
        setup(db)
        async with await a.start_server(echo, HOST, 15999):
            client = await a.create_subprocess_exec(XRAY, "run", "-c", str(TMP / "ingress.json"))
            try:
                await ready(17100)
                await phase(db, "old", False)
                await phase(db, "fast", False)
                await phase(db, "fast", True)
                before = totals(db)
                await phase(db, "old", False)
                assert all(
                    n == k and d > v and u > w for (n, d, u), (k, v, w) in zip(totals(db), before)
                )
                print("ROLLBACK_COUNTERS_OK", len(before))
            finally:
                if client.returncode is None:
                    client.terminate()
                await client.wait()


if __name__ == "__main__":
    if Path(__file__).parent != HERE or os.environ.get("REHEARSAL") != "isolated":
        raise SystemExit("Use rehearse.sh with its disposable Docker project")
    if len(sys.argv) == 2:
        import vpn_store

        assert sys.argv[1] in ("fast", "old")
        vpn_store.connect = lambda role: psycopg.connect(**PG, user=role)
        for var in ["CREDENTIALS_DIRECTORY", "STATE_DIRECTORY", "RUNTIME_DIRECTORY"]:
            os.environ[var] = str(TMP)
        api = runpy.run_path(str(HERE / (sys.argv[1] + ".py")))
        api["serve"].__globals__["XRAY"] = XRAY
        a.run(api["serve"]())
    else:
        a.run(a.wait_for(main(), 180))
