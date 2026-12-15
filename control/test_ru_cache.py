import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidTag

from auth import Auth, Denied
from nodes import snapshot
from ru_cache import LeaseCache


class Recovery(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.a = Auth(self.folder / "control.db")
        self.addCleanup(self.a.db.close)
        self.a.now = lambda: 100
        self.db = sqlite3.connect(self.folder / "state.db")
        self.addCleanup(self.db.close)
        self.key = os.urandom(32)
        self.cache = LeaseCache(self.db, self.folder, self.key)
        with self.a.db:
            self.a.db.execute(
                "INSERT INTO users VALUES('user','login','hash',NULL,'USER')"
            )
            self.a.db.execute("INSERT INTO subscriptions VALUES('user','ACTIVE',1000)")
            self.a.db.execute("INSERT INTO devices VALUES('dev','user','fixture',1)")
            self.a.db.execute(
                "INSERT INTO device_credentials VALUES('dev','fixture-uuid','secret-token')"
            )
        self.packet = snapshot(self.a, "RU", self.key, 60)
        self.cache.stage(self.packet, 100)
        self.cache.publish(self.packet)

    def test_expiry_and_no_identity(self):
        self.assertEqual(self.cache.recover(159), self.packet)
        self.assertIsNone(self.cache.recover(160))
        self.assertNotIn(b"fixture-uuid", self.cache.path.read_bytes())
        self.assertEqual(self.cache.path.stat().st_mode & 0o777, 0o600)
        self.assertRaises(
            InvalidTag, self.cache.stage, snapshot(self.a, "DE", self.key, 60), 110
        )

    def test_revoke_and_lost_ack(self):
        with self.a.db:
            self.a.db.execute("DELETE FROM devices")
        revoked = snapshot(self.a, "RU", self.key, 60)
        self.cache.stage(revoked, 101)
        self.assertIsNone(self.cache.recover(102))
        self.assertRaises(Denied, self.cache.stage, self.packet, 103)
        with patch("ru_cache.os.replace", side_effect=OSError):
            self.assertRaises(OSError, self.cache.publish, revoked)
        self.assertIsNone(self.cache.recover(104))
        self.cache.stage(revoked, 105)
        self.cache.publish(revoked)
        self.assertEqual(self.cache.recover(106), revoked)
        self.cache.path.write_bytes(self.packet)
        self.assertRaises(Denied, self.cache.recover, 107)

    def test_bad_cache_or_missing_checkpoint(self):
        self.cache.path.write_bytes(self.packet[:-1] + bytes([self.packet[-1] ^ 1]))
        self.assertRaises(InvalidTag, self.cache.recover, 101)
        self.cache.path.write_bytes(self.packet)
        with self.db:
            self.db.execute("DELETE FROM ru_checkpoint")
        self.assertIsNone(self.cache.recover(101))

    def test_persistent_reopen(self):
        with sqlite3.connect(self.folder / "state.db") as db:
            self.addCleanup(db.close)
            reopened = LeaseCache(db, self.folder, self.key)
            self.assertEqual(reopened.recover(140), self.packet)
            self.assertIsNone(reopened.recover(160))
            self.assertNotIn(b"fixture-uuid", db.serialize())
