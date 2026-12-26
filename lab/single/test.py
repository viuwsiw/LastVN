"""Run against the isolated single-DB lab only."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
from statistics import median, quantiles
from time import perf_counter
from uuid import uuid4

import psycopg
import node


def ru():
    return psycopg.connect(user="lab_ru", password=os.environ["RU_KEY"], autocommit=True,
                           connect_timeout=3, row_factory=node.dict_row)


def test(de, original, nick):
    def set_client(owner="ru", state="open", speed=100):
        return node.run(de, "de", "set", nick, owner, speed, 100000, state)

    def flow(db, side="ru"):
        return node.run(db, side, "flow", nick, 8000, 2000)

    with ru() as remote:
        try:
            remote.execute("UPDATE route SET owner='ru'")
        except psycopg.errors.InsufficientPrivilege:
            pass
        else:
            raise AssertionError("RU could modify policy")
        events = node.listen(remote, "ru", timeout=5)
        next(events)
        times = []
        for i in range(100):
            start = perf_counter()
            set_client(speed=100+i)
            plan = next(events)
            times.append((perf_counter()-start)*1000)
            assert plan["accounts"][nick]["mbps"] == 100+i
        print("100 DE commits to RU plan (ms)", "total", round(sum(times), 2),
              "median", round(median(times), 2), "p95", round(quantiles(times, n=20)[18], 2))
        cfg = dict(original, pir=original["cir"])
        node.change(de, "de", "qos", json.dumps(cfg))
        assert next(events)["config"] == cfg
        try:
            node.change(de, "de", "qos", json.dumps(dict(cfg, pir=0)))
        except ValueError:
            pass
        else:
            raise AssertionError("Bad QoS accepted")
        assert node.snapshot(de, "de")["config"] == cfg
        set_client(speed=cfg["pir"]+10)
        assert flow(remote)["rate"] == cfg["pir"]
        assert flow(de, "de") == {"denied": True}
        for state in ("blocked", "revoked"):
            set_client(state=state)
            assert flow(remote) == {"denied": True}
        set_client("de")
        assert flow(remote) == {"denied": True}
        assert flow(de, "de")["down"] == 8000
        print("RU permissions, QoS ceiling, rollback, block, revoke, handoff OK")
        de.execute("SELECT pg_terminate_backend(%s)", (remote.info.backend_pid,))
        try:
            flow(remote)
        except psycopg.OperationalError:
            pass
        else:
            raise AssertionError("Disconnected flow")
    set_client(speed=123)
    with ru() as restored:
        assert next(node.listen(restored, "ru"))["accounts"][nick]["mbps"] == 123
        print("Disconnected RU denied, reconnect snapshot OK")
    with ExitStack() as stack:
        connections = [stack.enter_context(ru()) for _ in range(16)]
        with ThreadPoolExecutor(16) as pool:
            grants = list(pool.map(flow, connections))
    row = node.run(de, "de", "show", nick)
    assert sum(g.get("down", 0)+g.get("up", 0) for g in grants) == 80000
    assert (row["downloaded"], row["uploaded"]) == (80000, 20000)
    print("16 concurrent requests, total", row["downloaded"], "+", row["uploaded"], "OK")

    clients = [(nick + str(i), "ru", 100, 0, "open") for i in range(100)]
    with ru() as remote:
        plans = node.listen(remote, "ru", timeout=5)
        next(plans)
        try:
            node.change(de, "de", "batch", clients)
        except ValueError:
            assert node.run(de, "de", "show", clients[0][0]) is None
        else:
            raise AssertionError("Expected default lab QoS capacity limit")
        # Reduced CIR is for this synthetic load only.
        node.change(de, "de", "qos", json.dumps(dict(node.DEFAULT, cir=100)))
        next(plans)
        times = []
        for i in range(30):
            start = perf_counter()
            node.change(de, "de", "batch", clients)
            plan = next(plans)
            times.append((perf_counter()-start)*1000)
            assert all(plan["accounts"][c[0]]["rev"] == i+1 for c in clients)
        print("30 batches of 100 to RU plan (ms) median", round(median(times), 2),
              "p95", round(quantiles(times, n=20, method="inclusive")[18], 2))


if __name__ == "__main__":
    with node.connect() as de:
        original = node.snapshot(de, "de")["config"]
        if original != node.DEFAULT:
            raise SystemExit("Use the default isolated lab for this test")
        nick = "lab" + uuid4().hex[:8]
        try:
            test(de, original, nick)
        finally:
            with de.transaction():
                for table in ("route", "lastvn.traffic", "lastvn.subscriptions",
                              "lastvn.limits", "lastvn.identities"):
                    names = [nick] + [nick + str(i) for i in range(100)]
                    de.execute(f"DELETE FROM {table} WHERE name=ANY(%s)", (names,))
                node.change(de, "de", "qos", json.dumps(original))
