"""Generate disposable records only, then rehearse the cutover and rollback."""

import os
import tempfile
import time
from contextlib import closing
from pathlib import Path

from auth import DAY, Auth, require
from nodes import allocate
from rollout import assign_once, backup, restore


def main():
    with tempfile.TemporaryDirectory() as root:
        a = Auth(Path(root) / "sample.db")
        now = a.now()
        ids = [f"fixture-{i}" for i in range(500)]
        with closing(a.db) as source:
            with source:
                source.executemany(
                    "INSERT INTO users(id,login,password) VALUES(?,?,'-')",
                    [(x, x) for x in ids],
                )
                source.executemany(
                    "INSERT INTO subscriptions VALUES(?,?,?)",
                    [
                        (x, ["ACTIVE", "BLOCKED", "PAUSED"][i % 3], now - DAY)
                        for i, x in enumerate(ids)
                    ],
                )
            key = os.urandom(32)
            before = backup(source, key)
            with closing(restore(before, key)) as staging:
                require(assign_once(staging, ids, now) == len(ids))
                require(
                    staging.execute(
                        "SELECT COUNT(*) FROM subscriptions WHERE expires=?",
                        (now + 30 * DAY,),
                    ).fetchone()[0]
                    == len(ids)
                )
                after = backup(staging, key)
            with closing(restore(after, key)) as restart:
                require(assign_once(restart, ids, now + DAY) == 0)
            with closing(restore(before, key)) as rollback:
                require(
                    rollback.execute(
                        "SELECT * FROM subscriptions ORDER BY uid"
                    ).fetchall()
                    == [
                        tuple(r)
                        for r in source.execute(
                            "SELECT * FROM subscriptions ORDER BY uid"
                        )
                    ]
                )
            print("RESTORE_OK initial=500 repeated=0 rollback=500")
        samples = [
            (d, n, u, i, 2000)
            for d in ("up", "down")
            for n in ("DE", "RU")
            for u in ids
            for i in range(3)
        ]
        start = time.monotonic()
        result = allocate(samples, {"DE": 24000, "RU": 1000})
        elapsed = time.monotonic() - start
        for d in ("up", "down"):
            for n, capacity in [("DE", 24000), ("RU", 1000)]:
                require(
                    abs(sum(v for k, v in result.items() if k[:2] == (d, n)) - capacity)
                    < 0.001
                )
            require(
                all(
                    abs(
                        sum(result[d, n, u, i] for n in ("DE", "RU") for i in range(3))
                        - 50
                    )
                    < 0.001
                    for u in ids
                )
            )
        print(f"PLANNER_OK samples={len(samples)} elapsed_ms={elapsed * 1000:.2f}")


if __name__ == "__main__":
    main()
