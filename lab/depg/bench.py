"""Fresh synthetic DB only. Replay the LastOS outbox with concurrent read traffic."""
import contextlib
import os
from pathlib import Path
import sqlite3
import statistics
import sys
import time
from concurrent.futures import ThreadPoolExecutor

import psycopg

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "database/vpn"))
import vpn_store

CG = Path(os.environ["CGROUP"])
ROUNDS = 24


def connect(role):
    return psycopg.connect(host=os.environ["SHOP_SOCKET"], user=role, connect_timeout=3,
                           dbname="lastvn_shop" if role == "shop_app" else "lastvn_accounts",
                           options="-c statement_timeout=4000 -c lock_timeout=1500")


vpn_store.connect = connect


def write(db, rows):
    names, down, up = map(list, zip(*rows))
    db.execute("""INSERT INTO lastvn.identities SELECT unnest(%s::text[])
                  ON CONFLICT DO NOTHING""", (names,))
    db.execute("""INSERT INTO lastvn.traffic AS t(name,downloaded,uploaded)
                  SELECT * FROM unnest(%s::text[], %s::bigint[], %s::bigint[])
                  ON CONFLICT(name) DO UPDATE SET downloaded=excluded.downloaded,
                    uploaded=excluded.uploaded WHERE (t.downloaded,t.uploaded)
                    IS DISTINCT FROM (excluded.downloaded,excluded.uploaded)""", (names, down, up))


def flush(cache, persistent=None):
    rows = cache.execute("SELECT nick,d,u FROM vpn_outbox").fetchall()
    if not rows:
        return
    with (connect("vpn_meter") if persistent is None else contextlib.nullcontext(persistent)) as db:
        with db.transaction():
            write(db, rows)
    with cache:
        cache.execute("DELETE FROM vpn_outbox")


class MeterWriter:
    """Only for the serialized LastOS outbox. Never retry a stale snapshot."""
    def __init__(self):
        self.db = None

    def close(self):
        if self.db is not None:
            self.db.close()
            self.db = None

    def __call__(self, cache):
        if not cache.execute("SELECT 1 FROM vpn_outbox LIMIT 1").fetchone():
            return
        if self.db is None:
            self.db = connect("vpn_meter")
        try:
            flush(cache, self.db)
        except psycopg.Error:
            self.close()
            raise


def check(cache):
    cache.execute("INSERT INTO vpn_outbox VALUES ('lab1',12345678901,45)")
    cache.commit()
    with connect("vpn_meter") as db:
        db.close()
        try:
            flush(cache, db)
        except psycopg.Error:
            pass
        else:
            raise AssertionError("offline write succeeded")
    assert cache.execute("SELECT count(*) FROM vpn_outbox").fetchone()[0] == 1
    flush(cache)
    assert vpn_store.counters("lab1")[:2] == (12345678901,45)
    for pair in [(12345678901,45),(0,0)]:
        cache.execute("INSERT INTO vpn_outbox VALUES ('lab1',?,?)", pair)
        cache.commit()
        flush(cache)
        assert vpn_store.counters("lab1")[:2] == pair
    print("RETRY_RESET_BIGINT_OK")
    with contextlib.closing(MeterWriter()) as writer:
        cache.execute("INSERT INTO vpn_outbox VALUES ('lab1',12,34)")
        cache.commit()
        writer(cache)
        with connect("vpn_meter") as killer:
            assert killer.execute("SELECT pg_terminate_backend(%s,3000)",
                                  (writer.db.info.backend_pid,)).fetchone()[0]
        cache.execute("INSERT INTO vpn_outbox VALUES ('lab1',56,78)")
        cache.commit()
        try:
            writer(cache)
        except psycopg.Error:
            assert writer.db is None
        else:
            raise AssertionError("Lost connection was ignored")
        assert cache.execute("SELECT d,u FROM vpn_outbox").fetchone() == (56,78)
        cache.execute("UPDATE vpn_outbox SET d=90,u=112")
        cache.commit()
        writer(cache)
        assert vpn_store.counters("lab1")[:2] == (90,112)
        cache.executemany("INSERT INTO vpn_outbox VALUES (?,?,?)",
                          [("lab1",111,222),("lab2",-1,222)])
        cache.commit()
        try:
            writer(cache)
        except psycopg.errors.CheckViolation:
            assert cache.execute("SELECT count(*) FROM vpn_outbox").fetchone()[0] == 2
        else:
            raise AssertionError("Invalid batch accepted")
        assert vpn_store.counters("lab1")[:2] == (90,112)
        cache.execute("DELETE FROM vpn_outbox")
        cache.commit()
    print("DISCONNECT_LATEST_ATOMIC_OK")


def read_portal(n):
    start = time.perf_counter()
    with connect("shop_app") as db:
        orders = db.execute("""SELECT id,state FROM portal.shop_orders WHERE uid=%s
                               ORDER BY created DESC LIMIT 10""", (n,)).fetchall()
        assert len(orders) == 10
    assert vpn_store.counters("lab1")[2:] == (0,0)
    return 1000*(time.perf_counter()-start)


def stats():
    return {k:int(v) for k,v in (line.split() for line in (CG/"cpu.stat").read_text().splitlines())}


def run(cache, pool, mode, size, offset):
    with contextlib.ExitStack() as stack:
        writer = {"base": vpn_store.replay, "batch": flush,
                  "reuse": stack.enter_context(contextlib.closing(MeterWriter()))}[mode]
        samples, reads, memory = [], [], []
        for i in range(-2, ROUNDS):
            items = [("lab"+str(n), offset+i+100+n, n+i+10) for n in range(1,size+1)]
            with cache:
                cache.executemany("INSERT INTO vpn_outbox VALUES (?,?,?)", items)
            if i == 0:
                before = stats()
                started = time.perf_counter()
            future = pool.submit(read_portal, i+2)
            tick = time.perf_counter()
            writer(cache)
            ms = (time.perf_counter()-tick)*1000
            latency = future.result()
            if i >= 0:
                samples.append(ms)
                reads.append(latency)
                memory.append(int((CG/"memory.current").read_text()))
        wall = time.perf_counter()-started
        after = stats()
        with connect("vpn_reader") as db:
            saved = dict((n,(d,u)) for n,d,u in db.execute("SELECT * FROM lastvn.traffic"))
            assert all(saved[n] == (d,u) for n,d,u in items)
        assert not cache.execute("SELECT 1 FROM vpn_outbox").fetchone()
        def p95(values):
            return statistics.quantiles(values, n=20, method="inclusive")[18]
        fields = [statistics.median(samples),p95(samples),p95(reads),
                  (after["usage_usec"]-before["usage_usec"])/1000,
                  (after["throttled_usec"]-before["throttled_usec"])/1000,
                  max(memory)/2**20,wall*1000]
        print("DEPG",sys.argv[1],size,mode,*(round(x,2) for x in fields))
        for key, values in (("write", samples), ("read", reads)):
            print("OBS",sys.argv[1],size,mode,key,*(round(x,3) for x in values))


with contextlib.closing(sqlite3.connect(":memory:")) as cache, ThreadPoolExecutor(1) as pool:
    cache.execute("CREATE TABLE vpn_outbox(nick TEXT PRIMARY KEY,d INTEGER,u INTEGER)")
    check(cache)
    for size in (17,100,500):
        for j,mode in enumerate(("reuse","batch","base","base","batch","reuse")):
            run(cache, pool, mode, size, 1000*j)
