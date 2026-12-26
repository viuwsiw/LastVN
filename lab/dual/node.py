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


def reconcile(de, ru, name):
    # All writers take the local user lock. Only the bridge locks both, DE first.
    with de.transaction():
        de.execute("SELECT FROM route WHERE name=%s FOR UPDATE", (name,))
        p = de.execute("SELECT * FROM policy WHERE name=%s", (name,)).fetchone()
        with ru.transaction():
            old = ru.execute("SELECT * FROM mirror WHERE name=%s FOR UPDATE", (name,)).fetchone()
            if old and old["rev"] > p["rev"]:
                raise RuntimeError("STALE_DE")
            if p["owner"] == "ru" and old:
                # Single writer, monotone lifetime counters. Replaying a committed
                # RU snapshot after losing the DE commit must never add it twice.
                de.execute("""UPDATE lastvn.traffic SET downloaded=greatest(downloaded,%s),
                              uploaded=greatest(uploaded,%s) WHERE name=%s""",
                           (old["downloaded"], old["uploaded"], name))
                p = de.execute("SELECT * FROM policy WHERE name=%s", (name,)).fetchone()
            p["enabled"] = p["owner"] == p["desired"] == "ru"
            ru.execute("""INSERT INTO mirror VALUES
                (%(name)s,%(rev)s,%(mbps)s,%(quota_bytes)s,%(denied)s,%(enabled)s,
                 now()+interval '5 seconds',%(downloaded)s,%(uploaded)s)
                ON CONFLICT(name) DO UPDATE SET
                (rev,mbps,quota_bytes,denied,enabled,expires,downloaded,uploaded)=
                (excluded.rev,excluded.mbps,excluded.quota_bytes,excluded.denied,
                 excluded.enabled,excluded.expires,excluded.downloaded,excluded.uploaded)""", p)
        # RU is disabled before DE can take over. In reverse, RU can only
        # enable on the NEXT pass after DE durably relinquishes ownership.
        if p["owner"] != p["desired"]:
            de.execute("UPDATE route SET owner=desired WHERE name=%s", (name,))


def bridge():
    while True:
        try:
            with connect("de") as de, connect("ru") as ru:
                while True:
                    for row in de.execute("SELECT name FROM route ORDER BY name"):
                        reconcile(de, ru, row["name"])
                    time.sleep(.25)
        except psycopg.Error as error:
            print("SYNC_RETRY", type(error).__name__)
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
