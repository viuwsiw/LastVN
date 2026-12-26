"""One DE ledger, disposable RU and DE lab workers."""
import asyncio
import json
import os
from pathlib import Path
import runpy
import sys
import time

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

ROOT = Path(__file__).resolve().parents[2]
if sys.platform == "win32":
    # The Linux installer is never invoked by this lab.
    sys.modules.setdefault("fcntl", type(sys)("fcntl"))
limits = runpy.run_path(str(ROOT / "lastos-limits.py"))
hq = runpy.run_path(str(ROOT / "qos/hq.py"))
DEFAULT = json.loads((ROOT / "qos/policy.json").read_text())
NODE = os.environ.get("NODE", "de")


def connect():
    return psycopg.connect(connect_timeout=3, autocommit=True, row_factory=dict_row,
                            options="-c statement_timeout=5000 -c idle_in_transaction_session_timeout=10000")


def snapshot(db, side):
    row = db.execute("""SELECT config, coalesce(
        (SELECT jsonb_object_agg(name, jsonb_build_object('mbps',mbps,'quota',quota_bytes,'rev',rev))
         FROM policy WHERE owner=%s AND NOT denied),'{}') AS accounts FROM qos""",
                     (side,)).fetchone()
    if not row:
        raise ValueError("Missing QoS")
    hq["validate"](row["config"], row["accounts"])
    return row


def change(db, side, action, *args):
    if side != "de":
        raise ValueError("DE only")
    with db.transaction():
        db.execute("SELECT pg_advisory_xact_lock(26122026)")
        if action == "qos":
            config = json.loads(args[0])
            db.execute("""INSERT INTO qos(config) VALUES (%s)
                       ON CONFLICT(singleton) DO UPDATE SET config=excluded.config""", (Jsonb(config),))
        elif action in ("set", "batch"):
            records = [args] if action == "set" else args[0]
            rows = []
            for name, owner, mbps, quota, state in records:
                limits["validate_nick"](name)
                if state not in ("open", "blocked", "revoked"):
                    raise ValueError("Invalid state")
                rows.append(dict(name=name, owner=owner, speed=int(mbps), quota=int(quota),
                                 blocked=state == "blocked", revoked=state == "revoked"))
            db.execute("""
                WITH input AS (
                    SELECT * FROM jsonb_to_recordset(%s) AS v(
                        name text, owner text, speed int, quota bigint, blocked bool, revoked bool)
                ), ids AS (
                    INSERT INTO lastvn.identities SELECT name FROM input ON CONFLICT DO NOTHING
                ), routes AS (
                    INSERT INTO route(name,owner) SELECT name,owner FROM input
                    ON CONFLICT(name) DO UPDATE SET owner=excluded.owner, rev=route.rev+1
                ), limits AS (
                    INSERT INTO lastvn.limits SELECT name,quota,speed,NULL,blocked,false,'{}' FROM input
                    ON CONFLICT(name) DO UPDATE SET mbps=excluded.mbps,
                        quota_bytes=excluded.quota_bytes,blocked=excluded.blocked
                ), subscriptions AS (
                    INSERT INTO lastvn.subscriptions SELECT name,NULL,revoked FROM input
                    ON CONFLICT(name) DO UPDATE SET revoked=excluded.revoked
                )
                INSERT INTO lastvn.traffic SELECT name,0,0 FROM input ON CONFLICT DO NOTHING
            """, (Jsonb(rows),))
        else:
            raise ValueError("Invalid action")
        # Same link policy per node. Validate against the busier node.
        load = db.execute("""SELECT config, coalesce((SELECT max(n) FROM (
            SELECT count(*) n FROM policy WHERE NOT denied GROUP BY owner
            ) counts),0) AS clients FROM qos""").fetchone()
        hq["validate"](load["config"], range(load["clients"]))
        db.execute("NOTIFY lastos_change")
    return {"ok": True}


def listen(db, side, timeout=None):
    db.execute("LISTEN lastos_change")
    yield snapshot(db, side)
    while True:
        # Exhaust the iterator to release psycopg's lock before querying.
        if not list(db.notifies(timeout=timeout, stop_after=1)):
            raise TimeoutError("No policy notification")
        yield snapshot(db, side)


class Sink:
    size = 0

    def write(self, data):
        self.size += len(data)

    def write_eof(self):
        pass

    async def drain(self):
        await asyncio.sleep(0)


class GrantedMeter(limits["Meter"]):
    def __init__(self, name, rate):
        # The transaction already limited these bytes and debited both directions.
        self.name = name
        self.connections = set()
        self.policy_changed = asyncio.Event()
        self.used = self.uploaded = 0
        self.locks = (asyncio.Lock(), asyncio.Lock())
        self.apply(dict(quota=0, mbps=rate))


async def exercise(name, grant, meter=None):
    if meter is None:
        meter = GrantedMeter(name, grant["rate"])
    a, b = Sink(), Sink()
    readers = [asyncio.StreamReader(), asyncio.StreamReader()]
    for reader, key in zip(readers, ("down", "up")):
        reader.feed_data(bytes(grant[key]))
        reader.feed_eof()
    await asyncio.gather(meter.download(readers[0], a), meter.upload(readers[1], b, [0]))
    return dict(down=a.size, up=b.size, rate=grant["rate"])


async def transfer(db, side, name, down, up, streams=1, window=1048576, rtt_ms=0):
    """One lab session per account. Only reserve data already queued."""
    if not (1 <= streams <= 64 and 1 <= window <= 1048576 and
            min(down, up, rtt_ms) >= 0 and db.autocommit):
        raise ValueError("Invalid transfer")
    meter = None
    calls = 0
    sent = [0, 0]
    started = time.perf_counter()
    while sent != [down, up]:
        d, u = down - sent[0], up - sent[1]
        take_d = min(d, max(window // 2, window - u))
        take_u = min(u, window - take_d)
        if rtt_ms:
            await asyncio.sleep(rtt_ms / 1000)
        calls += 1
        grant = await asyncio.to_thread(lambda: db.execute(
            "SELECT * FROM reserve(%s,%s,%s,%s)",
            (side, name, take_d, take_u)).fetchone())
        if not grant:
            break
        rate = grant["rate"]
        if meter is None:
            meter = GrantedMeter(name, rate)
        elif meter.rate != rate * 1_000_000 / 8:
            meter.apply(dict(quota=0, mbps=rate))
        # All streams share both pacing clocks. No DB locks during delivery.
        parts = [dict(rate=rate, **{
            key: grant[key] // streams + int(i < grant[key] % streams)
            for key in ("down", "up")}) for i in range(streams)]
        delivered = await asyncio.gather(*(exercise(name, part, meter) for part in parts))
        for i, key in enumerate(("down", "up")):
            sent[i] += sum(item[key] for item in delivered)
        if (grant["down"], grant["up"]) != (take_d, take_u):
            break
    elapsed = time.perf_counter() - started
    return dict(down=sent[0], up=sent[1], calls=calls, seconds=elapsed,
                mbps=round(sum(sent) * 8 / max(elapsed, 1e-9) / 1e6, 2))


def run(db, side, action, *args):
    if action in ("set", "qos"):
        return change(db, side, action, *args)
    if action == "show":
        return db.execute("SELECT * FROM policy WHERE name=%s", (args[0],)).fetchone()
    if action == "transfer":
        return asyncio.run(transfer(db, side, args[0], *map(int, args[1:])))
    if action == "flow":
        name, down, up = args
        if max(int(down), int(up)) > 131072:
            raise ValueError("Use transfer for larger requests")
        grant = db.execute("SELECT * FROM reserve(%s,%s,%s,%s)",
                           (side, name, int(down), int(up))).fetchone()
        return asyncio.run(exercise(name, grant)) if grant else dict(denied=True)
    raise ValueError("Use set, qos, show, transfer or flow")


def cli(args):
    with connect() as db:
        print(json.dumps(run(db, NODE, *args)))


def serve():
    path = Path(os.environ.get("LAB_PLAN", "/tmp/plan.json"))
    if NODE == "de":
        with connect() as db:
            if not db.execute("SELECT 1 FROM qos").fetchone():
                change(db, NODE, "qos", json.dumps(DEFAULT))
    while True:
        try:
            with connect() as db:
                for plan in listen(db, NODE):
                    tmp = path.with_suffix(".tmp")
                    tmp.write_text(json.dumps(plan))
                    for attempt in range(10):
                        try:
                            tmp.replace(path)
                            break
                        except PermissionError:
                            # Windows readers can briefly hold a shared file open.
                            if attempt == 9:
                                raise
                            time.sleep(.01)
                    print("PLAN", NODE, len(plan["accounts"]))
        except (psycopg.Error, ValueError) as error:
            path.unlink(missing_ok=True)
            print("OFFLINE", type(error).__name__)
            time.sleep(1)


if __name__ == "__main__":
    serve()
