"""Rehearsal on a detached Auth database. No service or live VPN writes."""

import os
import sqlite3
from contextlib import closing

from auth import DAY, require
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def backup(db, key, *, guard=None, prepare=None):
    with closing(sqlite3.connect(":memory:")) as copy:
        if guard is None:
            db.backup(copy)
        else:
            db.backup(copy, pages=64, progress=lambda *_: guard())
            guard(True)
        if prepare:
            prepare(copy)
        nonce = os.urandom(12)
        return nonce + AESGCM(key).encrypt(
            nonce, copy.serialize(), b"LastVN-control-v1"
        )


def restore(blob, key):
    raw = AESGCM(key).decrypt(blob[:12], blob[12:], b"LastVN-control-v1")
    db = sqlite3.connect(":memory:")
    try:
        db.deserialize(raw)
        require(
            db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            and not db.execute("PRAGMA foreign_key_check").fetchall()
        )
        return db
    except BaseException:
        db.close()
        raise


def assign_once(db, expected, now):
    with db:
        db.execute("BEGIN IMMEDIATE")
        if db.execute("SELECT 1 FROM rollout WHERE id='initial-30'").fetchone():
            return 0
        actual = {r[0] for r in db.execute("SELECT uid FROM subscriptions")}
        require(actual and actual == set(expected) and len(actual) == len(expected))
        total = db.execute(
            "UPDATE subscriptions SET expires=?", (now + 30 * DAY,)
        ).rowcount
        require(total == len(actual))
        db.execute("INSERT INTO rollout VALUES('initial-30',?,?)", (now, total))
        db.execute("DELETE FROM sub_grants")
        return total
