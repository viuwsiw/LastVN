import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import telegram_update as tg


class Update(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.enterContext(patch.object(tg.fix, "APP", root))
        self.files = {root / name: b"new" for name in tg.PREVIOUS}
        for path in self.files:
            path.write_bytes(b"old")
        self.enterContext(patch.dict(tg.PREVIOUS, {p.name: tg.fix.digest(b"old") for p in self.files}))
        self.verify = self.enterContext(patch.object(tg, "verify"))
        self.run_cmd = self.enterContext(patch.object(tg.subprocess, "run"))
        self.enterContext(patch.object(tg.time, "sleep"))

    def test_repeat(self):
        tg.update(self.files)
        tg.update(self.files)
        self.run_cmd.assert_called_once_with(["systemctl", "restart", "lastvn-portal"], check=True)
        self.assertTrue(all(p.read_bytes() == b"new" for p in self.files))

    def test_unknown_version(self):
        (tg.fix.APP / "oidc.py").write_bytes(b"custom")
        with self.assertRaises(ValueError):
            tg.update(self.files)
        self.run_cmd.assert_not_called()
        self.assertEqual((tg.fix.APP / "index.html").read_bytes(), b"old")

    def test_rollback(self):
        self.verify.side_effect = [None] + [ValueError()] * 3
        with self.assertRaises(ValueError):
            tg.update(self.files)
        self.assertEqual(self.run_cmd.call_count, 2)
        self.assertTrue(all(p.read_bytes() == b"old" for p in self.files))
