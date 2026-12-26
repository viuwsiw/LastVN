"""Run inside sync with the three schemas on argv. Only creates disposable DBs."""
import secrets
import sys
from contextlib import ExitStack
from unittest.mock import patch

import psycopg
from psycopg.rows import dict_row
import node


def isolated(stack, side, sql):
    admin = stack.enter_context(node.connect(side))
    name = "batch_" + secrets.token_hex(8)
    admin.execute("CREATE DATABASE " + name)
    stack.callback(admin.execute, "DROP DATABASE " + name)
    db = stack.enter_context(psycopg.connect(host=side+"-db", dbname=name,
        user="postgres", autocommit=True, row_factory=dict_row))
    db.execute(sql)
    return db


def exercise(de, ru):
    node.NODE = "de"
    names = ["batch%03d"%i for i in range(node.BATCH+3)]
    with de.transaction():
        for name in names:
            node.policy(de, name, "de", 1, 1000000, "open")
    # Upgrade existing records, then verify an idle pass writes nothing.
    node.install(de)
    node.install(ru)
    sync = lambda: node.reconcile(de, ru)
    assert sync() == node.BATCH
    assert sync() == 3 and sync() == 0
    before = ru.execute("SELECT name,xmin FROM mirror ORDER BY name").fetchall()
    for speed in [2,3,4]:
        node.policy(de, names[0], "de", speed, 1000000, "open")
    assert sync() == 1
    after = ru.execute("SELECT name,xmin FROM mirror ORDER BY name").fetchall()
    assert before[1:] == after[1:] and before[0] != after[0]
    assert ru.execute("SELECT mbps FROM mirror WHERE name='batch000'").fetchone()["mbps"] == 4
    print("BATCH_BOOTSTRAP_IDLE_COALESCE_OK")

    node.policy(de, names[0], "ru", 4, 1000000, "open")
    assert sync() == 1 and sync() == 1
    # Write through a regular connection so the bridge echo guard is inactive.
    with psycopg.connect(host="ru-db", user="postgres", dbname=ru.info.dbname,
                         autocommit=True) as local:
        def add():
            local.execute("UPDATE mirror SET uploaded=uploaded+11 WHERE name='batch000'")

        add()
        real_ack = node.ack

        def fail_between_commits(db, records):
            if db is de:
                raise RuntimeError("interrupted")
            real_ack(db, records)

        with patch.object(node, "ack", fail_between_commits):
            try:
                sync()
            except RuntimeError as err:
                assert str(err) == "interrupted"
            else:
                raise AssertionError("fault not injected")

        def concurrent_write(db, records):
            if db is ru:
                add()
            real_ack(db, records)

        with patch.object(node, "ack", concurrent_write):
            assert sync() == 1
        assert sync() == 1
        assert de.execute("SELECT uploaded FROM policy WHERE name='batch000'").fetchone()["uploaded"] == 22
        assert ru.execute("SELECT count(*) n FROM sync_pending").fetchone()["n"] == 0
        ru.execute("UPDATE mirror SET expires=now()-interval '1 second' WHERE enabled")
        assert sync() == 1
        assert ru.execute("SELECT expires>now() ok FROM mirror WHERE enabled").fetchone()["ok"]
        print("BATCH_REPLAY_CONCURRENT_ACK_LEASE_OK")


with ExitStack() as stack:
    exercise(isolated(stack, "de", sys.argv[1]), isolated(stack, "ru", sys.argv[2]))
