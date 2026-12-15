import os
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from auth import Auth
from scheduled import Deferred, restore, snapshot


class BackupTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        self.db = Auth(root / "test.db").db
        self.addCleanup(self.db.close)
        self.dest = root / "latest.enc"
        self.metrics = root / "lastvn.prom"
        self.key = os.urandom(32)
        self.dest.write_bytes(b"old")

    def save(self, level, age=0):
        self.metrics.write_text(
            f"lastvn_sample_timestamp_seconds {int(time.time()) - age}\nlastvn_governor_level {level}\n"
        )
        snapshot(self.db, self.key, self.dest, self.metrics)

    def test_defer_then_recover(self):
        for level, age in [(3, 0), (4, 0), (0, 30), (1, -50), (9, 0)]:
            self.assertRaises(Deferred, self.save, level, age)
            self.assertEqual(self.dest.read_bytes(), b"old")
        self.save(2)
        self.assertEqual(self.dest.stat().st_mode & 0o777, 0o600)
        with closing(restore(self.dest.read_bytes(), self.key)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM users").fetchone()[0], 0)

    def test_mid_copy_and_verification(self):
        with patch("scheduled.check_pressure", side_effect=[None, Deferred()]):
            self.assertRaises(Deferred, self.save, 0)
        with patch("scheduled.restore", side_effect=ValueError):
            self.assertRaises(ValueError, self.save, 0)
        self.assertEqual(self.dest.read_bytes(), b"old")
        self.assertEqual(list(self.dest.parent.glob("tmp*")), [])


class PlannerTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.source = self.root / "control.db"
        self.folder = self.root / "snapshots"
        self.folder.mkdir(mode=0o700)
        self.key = os.urandom(32)
        self.metrics = self.root / "metrics"
        self.day = int(time.time()) // 86400
        self.slot = self.day * 4
        self.db = Auth(self.source).db
        self.addCleanup(self.db.close)
        with self.db:
            self.db.execute(
                "INSERT INTO users VALUES('user','test','hash',NULL,'USER')"
            )
            self.db.execute(
                "INSERT INTO subscriptions VALUES('user','ACTIVE',?)",
                (int(time.time()) + 5000,),
            )
            self.db.execute("INSERT INTO devices VALUES('dev','user','fixture',1)")
            self.db.execute(
                "INSERT INTO device_credentials VALUES('dev','fixture-id','fixture-key')"
            )
            self.db.execute(
                "INSERT INTO sessions(sid,uid,expires) VALUES('secret','user',123)"
            )
            for offset in (-2, -1, 0):
                self.db.execute(
                    "INSERT INTO admin_audit VALUES(?,'user','test','target')",
                    ((self.day + offset) * 86400,),
                )
            self.db.execute(
                "INSERT INTO security_events VALUES(0,'user','fixture-event')"
            )
            self.db.execute(
                "INSERT INTO notices(uid,body,ts) VALUES('user','fixture-notice',1)"
            )

    def run_slot(self, slot, level=1):
        from scheduled import run_due

        self.metrics.write_text(
            f"lastvn_sample_timestamp_seconds {int(time.time())}\nlastvn_governor_level {level}\n"
        )
        return run_due(
            self.source, self.folder, self.key, self.metrics, now=slot * 21600
        )

    def test_schedule(self):
        self.assertRaises(Deferred, self.run_slot, self.slot, 4)
        self.assertEqual(list(self.folder.iterdir()), [])
        self.assertEqual(self.run_slot(self.slot), "VERIFIED")
        self.assertEqual(self.run_slot(self.slot), "CURRENT")
        self.assertEqual(self.run_slot(self.slot + 1), "VERIFIED")
        self.assertEqual(len(list(self.folder.iterdir())), 3)
        data = (self.folder / f"data-{self.slot}.enc").read_bytes()
        with closing(restore(data, self.key)) as rebuilt:
            for table in ("security_events", "admin_audit", "sessions", "notices"):
                self.assertEqual(
                    rebuilt.execute(f"SELECT count(*) FROM {table}").fetchone()[0], 0
                )
            self.assertEqual(
                rebuilt.execute("SELECT token FROM device_credentials").fetchone()[0],
                "fixture-key",
            )
        self.assertEqual(
            self.db.execute("SELECT count(*) FROM sessions").fetchone()[0], 1
        )
        audit = (self.folder / f"audit-{self.day - 1}.enc").read_bytes()
        with closing(restore(audit, self.key)) as rebuilt:
            self.assertEqual(
                rebuilt.execute("SELECT ts FROM admin_audit").fetchall(),
                [((self.day - 1) * 86400,)],
            )
            self.assertEqual(
                rebuilt.execute("SELECT name FROM sqlite_master").fetchall(),
                [("admin_audit",)],
            )

    def test_contention_and_pruning(self):
        from scheduled import lock_directory

        with lock_directory(self.folder):
            self.assertRaises(Deferred, self.run_slot, self.slot)
        self.run_slot(self.slot)
        old = self.folder / f"data-{self.slot}.enc"
        other = self.folder / "manual.enc"
        other.touch()
        self.assertRaises(Deferred, self.run_slot, self.slot + 28, 3)
        self.assertTrue(old.exists())
        self.run_slot(self.slot + 28)
        self.assertFalse(old.exists())
        self.assertTrue(other.exists())

    def test_missing_source(self):
        self.source = self.root / "missing.db"
        self.assertRaises(ValueError, self.run_slot, self.slot)
        self.assertFalse(self.source.exists())
