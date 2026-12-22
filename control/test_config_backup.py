import os
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidTag

import config_backup as configs
import scheduled
import verify_week
from auth import Auth


class Weekly(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.credentials = self.root / "credentials"
        self.data = self.root / "data"
        self.config = self.root / "config"
        for path in (self.credentials, self.data, self.config):
            path.mkdir(mode=0o700)
        self.db = self.root / "control.db"
        self.key = os.urandom(32)
        self.config_key = os.urandom(32)
        (self.credentials / "config.key").write_bytes(self.config_key)
        for name in configs.FILES:
            (self.credentials / name).write_bytes(b'{"fixture":"private-value"}')
        self.metrics = self.root / "metrics"
        self.pressure(0)
        self.week = scheduled.week_start(time.time())
        self.now = self.week * scheduled.DAY
        with closing(Auth(self.db).db) as db, db:
            db.executemany(
                "INSERT INTO admin_audit VALUES(?,'test','change','fixture')",
                [(self.now + i,) for i in (-8 * 86400, -1, 1)],
            )
            db.execute(
                "INSERT INTO security_events VALUES(?,'test','fixture')", (self.now,)
            )
            db.execute("INSERT INTO users VALUES('user','test','hash',NULL,'USER')")
            db.execute(
                "INSERT INTO subscriptions VALUES('user','ACTIVE',?)",
                (self.now + 300000,),
            )
            db.execute("INSERT INTO devices VALUES('dev','user','fixture',1)")
            db.execute("INSERT INTO device_credentials VALUES('dev','uuid','token')")

    def pressure(self, level):
        self.metrics.write_text(
            f"lastvn_sample_timestamp_seconds {int(time.time())}\nlastvn_governor_level {level}\n"
        )

    def run_config(self, days=0):
        return configs.run_due(
            self.credentials, self.config, self.metrics, self.now + days * 86400
        )

    def run_data(self, days=0):
        return scheduled.run_due(
            self.db, self.data, self.key, self.metrics, self.now + days * 86400
        )

    def verify(self, days=0):
        return verify_week.verify(
            self.data, self.config, self.week + days, self.key, self.config_key
        )

    def test_change_only(self):
        self.assertEqual(self.run_config(), "VERIFIED")
        self.assertEqual(self.run_config(), "CURRENT")
        original = self.config / "config-1.enc"
        self.assertNotIn(b"private-value", original.read_bytes())
        self.assertEqual(original.stat().st_mode & 0o777, 0o600)
        (self.credentials / "front.cfg").write_bytes(b"fixture-v2")
        self.assertEqual(self.run_config(), "VERIFIED")
        latest = configs.unpack(self.config / "config-2.enc", self.config_key)
        self.assertEqual(latest["front.cfg"], b"fixture-v2")
        self.assertNotEqual(configs.unpack(original, self.config_key), latest)
        self.assertEqual(len(list(self.config.glob("weekly-*"))), 1)

    def test_recovery_and_rotation(self):
        self.run_data()
        self.assertRaises(ValueError, self.verify)
        self.run_config()
        self.assertEqual(self.verify(), len(configs.FILES))
        with closing(
            scheduled.restore(
                (self.data / f"full-{self.week}.enc").read_bytes(), self.key
            )
        ) as rebuilt:
            self.assertEqual(
                rebuilt.execute("SELECT ts FROM admin_audit").fetchall(),
                [(self.now - 1,)],
            )
            self.assertEqual(
                rebuilt.execute("SELECT uuid FROM device_credentials").fetchone(),
                ("uuid",),
            )
        self.run_data(7)
        self.run_config(7)
        self.assertEqual(self.verify(7), len(configs.FILES))
        self.run_config(14)
        self.run_data(14)
        self.assertRaises(ValueError, self.verify)
        self.assertEqual(len(list(self.config.glob("weekly-*"))), 2)
        self.assertEqual(len(list(self.data.glob("full-*"))), 2)
        self.assertEqual(len(list(self.config.glob("config-*"))), 1)
        self.assertEqual(self.verify(7), len(configs.FILES))

    def test_substitution(self):
        self.run_data()
        self.run_config()
        self.run_data(7)
        self.run_config(7)
        for path, kind, error in [
            (self.data, "full", ValueError),
            (self.config, "weekly", InvalidTag),
        ]:
            current = path / f"{kind}-{self.week + 7}.enc"
            old = current.read_bytes()
            current.write_bytes((path / f"{kind}-{self.week}.enc").read_bytes())
            self.assertRaises(error, self.verify, 7)
            current.write_bytes(old)

    def test_damaged_and_busy(self):
        self.pressure(4)
        self.assertRaises(scheduled.Deferred, self.run_config)
        self.assertEqual(list(self.config.iterdir()), [])
        self.pressure(1)
        self.run_config()
        path = self.config / "config-1.enc"
        (self.credentials / "hq.json").write_text('{"limit":1}')
        with patch.object(configs, "unpack", side_effect=[{}, InvalidTag()]):
            self.assertRaises(InvalidTag, self.run_config)
        self.assertEqual(len(list(self.config.iterdir())), 2)
        self.assertEqual(len(configs.unpack(path, self.config_key)), len(configs.FILES))
        self.assertRaises(InvalidTag, configs.unpack, path, self.key)
        path.write_bytes(path.read_bytes()[:-1])
        self.assertRaises(InvalidTag, self.run_config)

    def test_bad_input(self):
        path = self.credentials / "front.cfg"
        path.unlink()
        self.assertRaises(ValueError, self.run_config)
        path.symlink_to(self.metrics)
        self.assertRaises(ValueError, self.run_config)
        path.unlink()
        path.write_bytes(b"x" * configs.MAX_BYTES)
        self.assertRaises(ValueError, self.run_config)
        self.assertEqual(list(self.config.iterdir()), [])

    def test_unit_allowlist(self):
        unit = Path(__file__).with_name("lastvn-config-backup.service").read_text()
        names = {
            line.split("=", 1)[1].split(":")[0]
            for line in unit.splitlines()
            if line.startswith("LoadCredential=")
        }
        self.assertEqual(names, set(configs.FILES) | {"config.key"})
