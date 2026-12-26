"""LastOS two-node rehearsal. No live config, credentials or public listeners."""
import asyncio
import json
import os
import runpy
import sqlite3
import time
from pathlib import Path

import psycopg
from psycopg.rows import dict_row

NODE = os.environ["NODE"]
limits = runpy.run_path(str(Path(__file__).with_name("lastos-limits.py")))


def connect(side):
    return psycopg.connect(host=side+"-db", dbname="lab", user="postgres",
                           connect_timeout=3, autocommit=True, row_factory=dict_row,
                           options="-c statement_timeout=5000 -c idle_in_transaction_session_timeout=10000")


BATCH = 128
PENDING = "SELECT name,generation FROM sync_pending ORDER BY generation LIMIT %s"
ACK = """DELETE FROM sync_pending p USING unnest(%s::text[],%s::bigint[]) AS a(name,g)
         WHERE p.name=a.name AND p.generation=a.g"""
MERGE = """UPDATE lastvn.traffic t SET downloaded=v.d, uploaded=v.u
           FROM unnest(%s::text[],%s::bigint[],%s::bigint[]) AS v(name,d,u)
           WHERE t.name=v.name AND (t.downloaded,t.uploaded) IS DISTINCT FROM (v.d,v.u)"""
PUSH = """INSERT INTO mirror(name,rev,mbps,quota_bytes,denied,enabled,expires,downloaded,uploaded)
          SELECT name,rev,mbps,quota_bytes,denied,enabled,now()+interval '5 seconds',downloaded,uploaded
          FROM jsonb_populate_recordset(NULL::mirror,%s::jsonb)
          ON CONFLICT(name) DO UPDATE SET
          (rev,mbps,quota_bytes,denied,enabled,expires,downloaded,uploaded)=
          (excluded.rev,excluded.mbps,excluded.quota_bytes,excluded.denied,
           excluded.enabled,excluded.expires,excluded.downloaded,excluded.uploaded)
          WHERE (mirror.rev,mirror.mbps,mirror.quota_bytes,mirror.denied,
                 mirror.enabled,mirror.downloaded,mirror.uploaded)
             IS DISTINCT FROM (excluded.rev,excluded.mbps,excluded.quota_bytes,
                 excluded.denied,excluded.enabled,excluded.downloaded,excluded.uploaded)
             OR (mirror.enabled AND mirror.expires <= now()+interval '2 seconds')"""


def install(db):
    with db.transaction():
        db.execute("SELECT pg_advisory_xact_lock(931638)")
        if not db.execute("SELECT to_regclass('public.sync_pending') AS t").fetchone()["t"]:
            db.execute(Path(__file__).with_name("pending.sql").read_text())
    # Only these dedicated bridge connections suppress echoing imported usage.
    db.execute("SET lab.sync = 'yes'")


def ack(db, records):
    if records:
        db.execute(ACK, ([p["name"] for p in records], [p["generation"] for p in records]))


def reconcile(de, ru):
    outgoing = de.execute(PENDING, (BATCH,)).fetchall()
    incoming = ru.execute(PENDING, (BATCH,)).fetchall()
    due = ru.execute("""SELECT name FROM mirror WHERE enabled
                        AND expires <= now()+interval '2 seconds' ORDER BY expires LIMIT %s""",
                     (BATCH,)).fetchall()
    names = sorted({r["name"] for r in outgoing + incoming + due})
    if not names:
        return 0

    with de.transaction():
        # Same lock order as the local writers. A fresh snapshot after acquiring
        # route locks includes any transfers that completed while waiting.
        de.execute("SELECT name FROM route WHERE name=ANY(%s) ORDER BY name FOR UPDATE", (names,))
        policies = de.execute("SELECT * FROM policy WHERE name=ANY(%s)", (names,)).fetchall()
        if len(policies) != len(names):
            raise RuntimeError("INCOMPLETE_POLICY")
        with ru.transaction():
            old = {r["name"]: r for r in ru.execute(
                """SELECT name,rev,downloaded,uploaded FROM mirror
                   WHERE name=ANY(%s) ORDER BY name FOR UPDATE""", (names,))}
            changes = []
            for p in policies:
                prev = old.get(p["name"])
                if prev and prev["rev"] > p["rev"]:
                    raise RuntimeError("STALE_DE")
                if p["owner"] == "ru":
                    if not prev:
                        raise RuntimeError("MISSING_RU_COUNTERS")
                    for key in ("downloaded", "uploaded"):
                        p[key] = max(p[key], prev[key])
                    changes.append((p["name"], p["downloaded"], p["uploaded"]))
                p["enabled"] = p["owner"] == p["desired"] == "ru"
            if changes:
                de.execute(MERGE, tuple(map(list, zip(*changes))))
            ru.execute(PUSH, (json.dumps(policies),))
        # RU commits disabled before DE takes ownership. In reverse, the route
        # trigger enqueues another pass so RU enables only after the DE commit.
        ack(de, outgoing)
        de.execute("UPDATE route SET owner=desired WHERE name=ANY(%s) AND owner<>desired", (names,))
    # A crash here leaves a safe replay. Never acknowledge a newer RU write.
    ack(ru, incoming)
    return max(len(outgoing), len(incoming), len(due))


def bridge():
    while True:
        try:
            with connect("de") as de, connect("ru") as ru:
                install(de)
                install(ru)
                while True:
                    if reconcile(de, ru) < BATCH:
                        time.sleep(.25)
        except psycopg.Error as error:
            print("SYNC_RETRY", type(error).__name__, error.sqlstate)
            time.sleep(1)


def policy(db, name, side, speed, quota, state):
    if NODE != "de" or state not in ("open", "blocked", "revoked"):
        raise SystemExit("DE only: set NAME de|ru MBPS BYTES open|blocked|revoked")
    db.execute("INSERT INTO lastvn.identities VALUES (%s) ON CONFLICT DO NOTHING", (name,))
    db.execute("""INSERT INTO route(name,desired) VALUES (%s,%s) ON CONFLICT(name)
                  DO UPDATE SET desired=excluded.desired, rev=route.rev+1""", (name,side))
    db.execute("""INSERT INTO lastvn.limits VALUES (%s,%s,%s,NULL,%s,false,'{}')
        ON CONFLICT(name) DO UPDATE SET mbps=excluded.mbps,quota_bytes=excluded.quota_bytes,
        blocked=excluded.blocked""", (name,int(quota),int(speed),state=="blocked"))
    db.execute("""INSERT INTO lastvn.subscriptions VALUES (%s,NULL,%s)
                  ON CONFLICT(name) DO UPDATE SET revoked=excluded.revoked""", (name,state=="revoked"))
    db.execute("INSERT INTO lastvn.traffic VALUES (%s,0,0) ON CONFLICT DO NOTHING", (name,))


class Sink:
    def __init__(self):
        self.size = 0

    def write(self, data):
        self.size += len(data)

    def write_eof(self):
        pass

    async def drain(self):
        await asyncio.sleep(0)


async def exercise(p, down, up):
    # Only the Meter's constructor and cutoff use this empty scratch ledger.
    cache = sqlite3.connect(":memory:")
    try:
        cache.execute(limits["UPLOAD_SCHEMA"])
        cache.execute("CREATE TABLE usage(nick TEXT PRIMARY KEY,bytes INTEGER)")
        meter = limits["Meter"](p["name"], dict(quota=p["quota_bytes"], mbps=p["mbps"]), cache)
        meter.used, meter.uploaded = p["downloaded"], p["uploaded"]
        readers = [asyncio.StreamReader(), asyncio.StreamReader()]
        for reader, count in zip(readers, (down, up)):
            if not 0 <= count <= 131072:
                raise ValueError("chunk out of range")
            reader.feed_data(bytes(count))
            reader.feed_eof()
        a, b = Sink(), Sink()
        start = time.monotonic()
        await asyncio.gather(meter.download(readers[0], a), meter.upload(readers[1], b, [0]))
        return dict(down=a.size, up=b.size, seconds=time.monotonic()-start)
    finally:
        cache.close()


def run(db, action, name, *args):
    limits["validate_nick"](name)
    if action == "set":
        policy(db,name,*args)
    if NODE == "de":
        db.execute("SELECT FROM route WHERE name=%s FOR UPDATE", (name,))
        p = db.execute("SELECT *,owner='de' AS valid FROM policy WHERE name=%s",(name,)).fetchone()
    else:
        p = db.execute("""SELECT *,enabled AND expires>clock_timestamp() AS valid
                          FROM mirror WHERE name=%s FOR UPDATE""",(name,)).fetchone()
    if action in ("show","set"):
        return p
    if action != "flow":
        raise SystemExit("use set, show or flow")
    if not p or not p["valid"] or p["denied"]:
        return dict(denied=True)
    result = asyncio.run(exercise(p,*map(int,args)))
    table = "mirror" if NODE=="ru" else "lastvn.traffic"
    db.execute(f"UPDATE {table} SET downloaded=downloaded+%s,uploaded=uploaded+%s WHERE name=%s",
               (result["down"],result["up"],name))
    return result


def cli(args):
    with connect(NODE) as db, db.transaction():
        result = run(db,*args)
    print(json.dumps(result, default=str))


if __name__ == "__main__":
    if NODE=="sync":
        bridge()
    else:
        with connect(NODE) as db:
            print("LASTOS_LAB", NODE, db.execute("SHOW server_version").fetchone())
        while True:
            time.sleep(3600)
